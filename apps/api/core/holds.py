"""Explicit security authority, project serialization and permanent verdict invalidation."""

from datetime import timedelta

from django.db import transaction
from django.db.models import Q
from django.http import Http404
from django.utils import timezone
from rest_framework import serializers
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import authorize, has_permission
from .models import AuditEvent, Project, SecurityHold
from .project_views import StrictInput


def active(project_id, mr_iid=None):
    rows = SecurityHold.objects.filter(
        project_id=project_id, released_at__isnull=True, expires_at__gt=timezone.now()
    )
    return (
        rows.filter(Q(mr_iid__isnull=True) | Q(mr_iid=mr_iid))
        if mr_iid
        else rows.filter(mr_iid__isnull=True)
    )


def metadata(row):
    return {
        "id": row.id,
        "project_id": row.project_id,
        "mr_iid": row.mr_iid,
        "reason": row.reason,
        "created_by": row.created_by.username,
        "created_at": row.created_at,
        "expires_at": row.expires_at,
        "released_at": row.released_at,
        "released_by": row.released_by.username if row.released_by_id else None,
        "release_reason": row.release_reason,
        "active": row.released_at is None and row.expires_at > timezone.now(),
    }


def snapshot(project_id, mr_iid=None):
    return [
        {
            "id": str(r.id),
            "mr_iid": r.mr_iid,
            "reason": r.reason,
            "created_at": r.created_at.isoformat(),
            "expires_at": r.expires_at.isoformat(),
        }
        for r in active(project_id, mr_iid).order_by("created_at")
    ]


class HoldInput(StrictInput):
    reason = serializers.CharField(min_length=3, max_length=2000)
    expires_at = serializers.DateTimeField()
    mr_iid = serializers.IntegerField(
        min_value=1, max_value=2**63 - 1, allow_null=True, required=False, default=None
    )

    def validate_expires_at(self, value):
        if not timezone.now() < value <= timezone.now() + timedelta(days=7):
            raise serializers.ValidationError("Hold expiry must be in the next 7 days")
        return value


class ReleaseInput(StrictInput):
    reason = serializers.CharField(min_length=3, max_length=2000)


class Holds(APIView):
    def get(self, request, id):
        p = authorize(request.user, id, "gate:read")
        return Response(
            {
                "results": [
                    metadata(r)
                    for r in SecurityHold.objects.filter(project=p)
                    .select_related("created_by", "released_by")
                    .order_by("-created_at")[:100]
                ],
                "can_manage": has_permission(request.user, p, "gate:hold"),
                "security_revision": p.security_revision,
            }
        )

    def post(self, request, id):
        authorize(request.user, id, "gate:hold")
        data = HoldInput(data=request.data)
        data.is_valid(raise_exception=True)
        with transaction.atomic():
            p = Project.objects.select_for_update(no_key=True).get(id=id)
            authorize(request.user, id, "gate:hold")
            row = SecurityHold.objects.create(
                project=p, created_by=request.user, **data.validated_data
            )
            p.security_revision += 1
            p.save(update_fields=["security_revision"])
            AuditEvent.objects.create(
                project=p, actor=request.user, action="gate.hold_created", resource_id=row.id
            )
        return Response(metadata(row), status=201)


class Release(APIView):
    def post(self, request, id, hold_id):
        authorize(request.user, id, "gate:hold")
        data = ReleaseInput(data=request.data)
        data.is_valid(raise_exception=True)
        with transaction.atomic():
            p = Project.objects.select_for_update(no_key=True).get(id=id)
            authorize(request.user, id, "gate:hold")
            row = (
                SecurityHold.objects.filter(project=p, id=hold_id)
                .select_related("created_by", "released_by")
                .first()
            )
            if row is None:
                raise Http404
            if row.released_at is None:
                row.released_at = timezone.now()
                row.released_by = request.user
                row.release_reason = data.validated_data["reason"]
                row.save(update_fields=["released_at", "released_by", "release_reason"])
                p.security_revision += 1
                p.save(update_fields=["security_revision"])
                AuditEvent.objects.create(
                    project=p, actor=request.user, action="gate.hold_released", resource_id=row.id
                )
        return Response(metadata(row))
