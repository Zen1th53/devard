"""Explicit global administration, with reasons, audit and last-admin protection."""

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import (
    CommonPasswordValidator,
    MinimumLengthValidator,
    NumericPasswordValidator,
    validate_password,
)
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import transaction
from django.http import Http404
from rest_framework import serializers
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response
from rest_framework.views import APIView

from .models import (
    AuditEvent,
    ExternalIdentity,
    Organization,
    OrganizationMembership,
    SystemAuditEvent,
)
from .project_views import StrictInput


def require_admin(user):
    # Refresh authority for administrative writes, including long-lived test/service contexts.
    current = get_user_model().objects.filter(pk=user.pk, is_active=True, is_superuser=True).first()
    if not user.is_authenticated or current is None:
        raise PermissionDenied("ASOC Administrator required")
    return current


def audit(actor, action, resource, reason, changes=None):
    SystemAuditEvent.objects.create(
        actor=actor, action=action, resource=str(resource), reason=reason, changes=changes or {}
    )


class ReasonInput(StrictInput):
    reason = serializers.CharField(min_length=3, max_length=2000)


class UserInput(ReasonInput):
    username = serializers.RegexField(r"^[\w.@+-]+$", max_length=150)
    email = serializers.EmailField(max_length=254, required=False, allow_blank=True)
    password = serializers.CharField(
        required=False, allow_blank=True, write_only=True, max_length=256
    )
    sso_subject = serializers.CharField(required=False, allow_blank=True, max_length=255)


class UserChange(ReasonInput):
    is_active = serializers.BooleanField(required=False)
    system_role = serializers.ChoiceField(choices=["administrator", "user"], required=False)


def user_data(user):
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "is_active": user.is_active,
        "system_role": "administrator" if user.is_superuser else "user",
        "date_joined": user.date_joined,
        "last_login": user.last_login,
        "sso": ExternalIdentity.objects.filter(user=user).exists(),
    }


class Users(APIView):
    def get(self, request):
        require_admin(request.user)
        query = get_user_model().objects.order_by("username")
        search = request.query_params.get("search", "").strip()
        if search:
            from django.db.models import Q

            query = query.filter(Q(username__icontains=search) | Q(email__icontains=search))
        return Response(
            {
                "results": [user_data(u) for u in query[:200]],
                "count": query.count(),
                "auth_mode": settings.AUTH_MODE,
            }
        )

    def post(self, request):
        require_admin(request.user)
        data = UserInput(data=request.data)
        data.is_valid(raise_exception=True)
        values = data.validated_data
        password = values.get("password")
        subject = values.get("sso_subject")
        if settings.AUTH_MODE == "oidc" and not subject:
            raise serializers.ValidationError(
                "Для SSO укажите точный subject пользователя из настроенного провайдера"
            )
        if subject and (not settings.OIDC_ISSUER or password):
            raise serializers.ValidationError(
                "Для SSO нужен настроенный issuer; локальный пароль не требуется"
            )
        if not subject and not password:
            raise serializers.ValidationError("Укажите пароль для локальной учётной записи")
        if password:
            try:
                validate_password(
                    password,
                    password_validators=[
                        MinimumLengthValidator(12),
                        CommonPasswordValidator(),
                        NumericPasswordValidator(),
                    ],
                )
            except DjangoValidationError as exc:
                raise serializers.ValidationError({"password": exc.messages}) from None
        with transaction.atomic():
            # Lock existing administrators to serialize mutations of the global authority set.
            list(
                get_user_model()
                .objects.select_for_update()
                .filter(is_superuser=True)
                .order_by("id")
            )
            actor = require_admin(request.user)
            if get_user_model().objects.filter(username=values["username"]).exists():
                raise serializers.ValidationError("Логин уже занят")
            if (
                subject
                and ExternalIdentity.objects.filter(
                    issuer=settings.OIDC_ISSUER, subject=subject
                ).exists()
            ):
                raise serializers.ValidationError("SSO identity уже связана с аккаунтом")
            user = get_user_model().objects.create_user(
                username=values["username"],
                email=values.get("email", ""),
                password=password or None,
            )
            if subject:
                ExternalIdentity.objects.create(
                    user=user, issuer=settings.OIDC_ISSUER, subject=subject
                )
            audit(
                actor,
                "user.created",
                user.pk,
                values["reason"],
                {"username": user.username, "sso": bool(subject)},
            )
        return Response(user_data(user), status=201)


class UserDetail(APIView):
    def patch(self, request, user_id):
        require_admin(request.user)
        data = UserChange(data=request.data)
        data.is_valid(raise_exception=True)
        values = data.validated_data
        if not set(values) & {"is_active", "system_role"}:
            raise serializers.ValidationError("Выберите изменение статуса или системной роли")
        with transaction.atomic():
            list(
                get_user_model()
                .objects.select_for_update()
                .filter(is_superuser=True)
                .order_by("id")
            )
            actor = require_admin(request.user)
            user = get_user_model().objects.select_for_update().filter(pk=user_id).first()
            if user is None:
                raise Http404
            active = values.get("is_active", user.is_active)
            admin = (
                values.get("system_role", "administrator" if user.is_superuser else "user")
                == "administrator"
            )
            if user.pk == actor.pk and (not active or not admin):
                raise serializers.ValidationError(
                    "Нельзя отключить себя или снять собственную системную роль"
                )
            if (
                user.is_superuser
                and user.is_active
                and (not active or not admin)
                and not get_user_model()
                .objects.filter(is_superuser=True, is_active=True)
                .exclude(pk=user.pk)
                .exists()
            ):
                raise serializers.ValidationError(
                    "Нельзя удалить последнего активного ASOC Administrator"
                )
            before = {
                "is_active": user.is_active,
                "system_role": "administrator" if user.is_superuser else "user",
            }
            user.is_active, user.is_superuser = active, admin
            user.save(update_fields=["is_active", "is_superuser"])
            audit(
                actor,
                "user.access_changed",
                user.pk,
                values["reason"],
                {
                    "before": before,
                    "after": {
                        "is_active": active,
                        "system_role": "administrator" if admin else "user",
                    },
                },
            )
        return Response(user_data(user))


class OrganizationInput(ReasonInput):
    name = serializers.CharField(max_length=200)


class Organizations(APIView):
    def get(self, request):
        require_admin(request.user)
        return Response(
            {
                "results": [
                    {
                        "id": str(o.id),
                        "name": o.name,
                        "members": list(
                            OrganizationMembership.objects.filter(organization=o).values(
                                "user_id", "user__username", "role"
                            )
                        ),
                    }
                    for o in Organization.objects.order_by("name")
                ]
            }
        )

    def post(self, request):
        data = OrganizationInput(data=request.data)
        data.is_valid(raise_exception=True)
        with transaction.atomic():
            actor = require_admin(request.user)
            org = Organization.objects.create(name=data.validated_data["name"])
            OrganizationMembership.objects.create(organization=org, user=actor, role="owner")
            audit(actor, "organization.created", org.pk, data.validated_data["reason"])
        return Response({"id": str(org.id), "name": org.name}, status=201)


class OrganizationMemberInput(ReasonInput):
    user_id = serializers.IntegerField(min_value=1)
    role = serializers.ChoiceField(choices=["owner", "member", "remove"])


class OrganizationDetail(APIView):
    def patch(self, request, organization_id):
        data = OrganizationInput(data=request.data)
        data.is_valid(raise_exception=True)
        with transaction.atomic():
            actor = require_admin(request.user)
            org = Organization.objects.select_for_update().filter(pk=organization_id).first()
            if org is None:
                raise Http404
            old = org.name
            org.name = data.validated_data["name"]
            org.save(update_fields=["name"])
            audit(
                actor,
                "organization.renamed",
                org.pk,
                data.validated_data["reason"],
                {"before": old, "after": org.name},
            )
        return Response({"id": str(org.id), "name": org.name})

    def post(self, request, organization_id):
        data = OrganizationMemberInput(data=request.data)
        data.is_valid(raise_exception=True)
        v = data.validated_data
        with transaction.atomic():
            actor = require_admin(request.user)
            org = Organization.objects.select_for_update().filter(pk=organization_id).first()
            if org is None or not get_user_model().objects.filter(pk=v["user_id"]).exists():
                raise Http404
            members = OrganizationMembership.objects.filter(organization=org)
            current = members.filter(user_id=v["user_id"]).first()
            if (
                current
                and current.role == "owner"
                and v["role"] != "owner"
                and not members.filter(role="owner").exclude(pk=current.pk).exists()
            ):
                raise serializers.ValidationError("Сначала назначьте другого Owner организации")
            if v["role"] == "remove":
                members.filter(user_id=v["user_id"]).delete()
            else:
                OrganizationMembership.objects.update_or_create(
                    organization=org, user_id=v["user_id"], defaults={"role": v["role"]}
                )
            audit(
                actor,
                "organization.membership_changed",
                org.pk,
                v["reason"],
                {"user_id": v["user_id"], "role": v["role"]},
            )
        return Response({"updated": True})


class Audit(APIView):
    def get(self, request):
        require_admin(request.user)
        return Response(
            {
                "system": [
                    {
                        "id": str(e.id),
                        "at": e.created_at,
                        "actor": e.actor.username,
                        "action": e.action,
                        "resource": e.resource,
                        "reason": e.reason,
                        "changes": e.changes,
                    }
                    for e in SystemAuditEvent.objects.select_related("actor").order_by(
                        "-created_at"
                    )[:200]
                ],
                "projects": [
                    {
                        "id": str(e.id),
                        "at": e.created_at,
                        "actor": e.actor.username if e.actor_id else "system",
                        "action": e.action,
                        "resource": str(e.resource_id),
                        "project": e.project.name,
                    }
                    for e in AuditEvent.objects.select_related("actor", "project").order_by(
                        "-created_at"
                    )[:200]
                ],
            }
        )
