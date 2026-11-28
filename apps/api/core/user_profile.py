"""Self-service contact profile; never mutates identity bindings or authorization."""

import io
import uuid
import warnings

from django.contrib.auth import get_user_model
from django.db import transaction
from django.http import HttpResponse
from PIL import Image, ImageOps, UnidentifiedImageError
from rest_framework import serializers
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import accessible_projects, effective_access
from .models import ExternalIdentity, GroupMembership, OrganizationMembership, UserProfile


class ProfileInput(serializers.Serializer):
    display_name = serializers.CharField(max_length=100, allow_blank=True)
    email = serializers.EmailField(max_length=254, allow_blank=True)


def profile_data(user):
    from django.conf import settings

    profile = UserProfile.objects.filter(user=user).first()
    return {
        "username": user.username,
        "can_change_password": settings.AUTH_MODE == "local" and user.has_usable_password(),
        "display_name": profile.display_name if profile else user.get_full_name(),
        "email": user.email,
        "avatar_url": (
            f"/api/v1/me/avatar?v={profile.avatar_revision}" if profile and profile.avatar else None
        ),
        "system_role": "administrator" if user.is_superuser else "user",
        "active": user.is_active,
        "date_joined": user.date_joined,
        "last_login": user.last_login,
        "identity_providers": list(
            ExternalIdentity.objects.filter(user=user).values_list("issuer", flat=True)
        ),
        "organizations": [
            {"id": str(m.organization_id), "name": m.organization.name, "role": m.role}
            for m in OrganizationMembership.objects.filter(user=user).select_related("organization")
        ],
        "groups": [
            {
                "id": str(m.group_id),
                "name": m.group.name,
                "organization": m.group.organization.name,
                "role": m.role,
            }
            for m in GroupMembership.objects.filter(user=user).select_related("group__organization")
        ],
    }


class Profile(APIView):
    def get(self, request):
        return Response(profile_data(request.user))

    def patch(self, request):
        if not isinstance(request.data, dict) or set(request.data) != {"display_name", "email"}:
            raise serializers.ValidationError(
                "Допустимы только имя для отображения и контактный email"
            )
        data = ProfileInput(data=request.data)
        data.is_valid(raise_exception=True)
        with transaction.atomic():
            user = get_user_model().objects.select_for_update().get(pk=request.user.pk)
            profile, _ = UserProfile.objects.get_or_create(user=user)
            profile.display_name = data.validated_data["display_name"]
            profile.save(update_fields=["display_name"])
            user.email = data.validated_data["email"]
            user.save(update_fields=["email"])
        return Response(profile_data(user))


class Access(APIView):
    def get(self, request):
        return Response(
            {
                "results": [
                    {
                        "id": str(p.id),
                        "name": p.name,
                        "organization": p.organization.name,
                        **effective_access(request.user, p),
                    }
                    for p in accessible_projects(request.user)
                    .select_related("organization")
                    .order_by("name")
                ]
            }
        )


def normalize_avatar(upload):
    if upload is None or upload.size > 512 * 1024:
        raise serializers.ValidationError("Выберите PNG, JPEG или WebP размером до 512 КБ")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(upload) as source:
                if (
                    source.format not in {"PNG", "JPEG", "WEBP"}
                    or source.width * source.height > 16_000_000
                ):
                    raise ValueError()
                source.load()
                image = ImageOps.fit(ImageOps.exif_transpose(source).convert("RGBA"), (256, 256))
                # Fresh pixels remove metadata and any non-image payload before storage.
                clean = Image.new("RGBA", image.size)
                clean.paste(image)
                output = io.BytesIO()
                clean.save(output, format="PNG")
                return output.getvalue()
    except (
        UnidentifiedImageError,
        OSError,
        ValueError,
        Image.DecompressionBombError,
        Image.DecompressionBombWarning,
    ):
        raise serializers.ValidationError(
            "Не удалось прочитать изображение. Используйте PNG, JPEG или WebP до 16 мегапикселей"
        ) from None


class Avatar(APIView):
    def get(self, request):
        profile = UserProfile.objects.filter(user=request.user).first()
        if not profile or not profile.avatar:
            return Response({"detail": "Аватар не установлен"}, status=404)
        response = HttpResponse(bytes(profile.avatar), content_type="image/png")
        response["Cache-Control"] = "private, no-store"
        response["X-Content-Type-Options"] = "nosniff"
        return response

    def post(self, request):
        if set(request.data) != {"avatar"}:
            raise serializers.ValidationError("Требуется только файл avatar")
        content = normalize_avatar(request.FILES.get("avatar"))
        return self.save(request.user, content)

    def delete(self, request):
        return self.save(request.user, b"")

    def save(self, user, content):
        with transaction.atomic():
            get_user_model().objects.select_for_update().get(pk=user.pk)
            profile, _ = UserProfile.objects.get_or_create(user=user)
            profile.avatar = content
            profile.avatar_revision = uuid.uuid4()
            profile.save(update_fields=["avatar", "avatar_revision"])
        return Response(profile_data(user))


class ChangePassword(APIView):
    def post(self, request):
        from django.conf import settings
        from django.contrib.auth import update_session_auth_hash
        from django.contrib.auth.password_validation import (
            CommonPasswordValidator,
            MinimumLengthValidator,
            NumericPasswordValidator,
            UserAttributeSimilarityValidator,
            validate_password,
        )
        from django.core.exceptions import ValidationError

        from .models import SystemAuditEvent
        from .password_login import check_credentials

        if settings.AUTH_MODE != 'local' or not request.user.has_usable_password():
            return Response({'detail': 'Пароль этой учётной записи управляется SSO-провайдером'}, status=403)
        if not isinstance(request.data, dict) or set(request.data) != {'current_password','new_password'}:
            raise serializers.ValidationError('Укажите текущий и новый пароль')
        old, new = request.data['current_password'], request.data['new_password']
        if not all(isinstance(v,str) and 1 <= len(v) <= 256 for v in (old,new)):
            raise serializers.ValidationError('Некорректный пароль')
        if old == new:
            raise serializers.ValidationError('Новый пароль должен отличаться от текущего')
        try:
            validate_password(new, user=request.user, password_validators=[
                MinimumLengthValidator(16), CommonPasswordValidator(), NumericPasswordValidator(),
                UserAttributeSimilarityValidator(),
            ])
        except ValidationError as error:
            raise serializers.ValidationError({'new_password':error.messages}) from None
        with transaction.atomic():
            user = get_user_model().objects.select_for_update().get(pk=request.user.pk)
            matched, retry = check_credentials(request, user.username, old)
            if retry:
                return Response({'detail':'Слишком много попыток. Повторите позже.'}, status=429, headers={'Retry-After':str(retry)})
            if matched is None:
                return Response({'detail':'Текущий пароль неверен'}, status=403)
            user.set_password(new)
            user.save(update_fields=['password'])
            SystemAuditEvent.objects.create(actor=user, action='user.password_changed',
                                           resource=str(user.pk), reason='Self-service password change')
            update_session_auth_hash(request, user)
        return Response({'changed':True})
