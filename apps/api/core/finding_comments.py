"""Append-only project-scoped discussion, independent from triage decisions."""

from django.db import transaction
from django.http import Http404
from rest_framework import serializers
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import accessible_projects, authorize, has_permission
from .models import AuditEvent, Finding, FindingComment
from .project_views import StrictInput


class CommentInput(StrictInput):
    body = serializers.CharField(min_length=1, max_length=10000, trim_whitespace=True)


def finding_for(user, id):
    finding = Finding.objects.filter(id=id, project__in=accessible_projects(user)).first()
    if finding is None:
        raise Http404
    return finding


def data(row):
    return {
        "id": str(row.id),
        "author": row.author.username,
        "body": row.body,
        "created_at": row.created_at.isoformat(),
    }


class Comments(APIView):
    def get(self, request, id):
        finding = finding_for(request.user, id)
        authorize(request.user, finding.project_id, "findings:read")
        rows = finding.comments.select_related("author").order_by("-created_at", "-id")
        try:
            offset = max(0, int(request.query_params.get("offset", 0)))
        except ValueError:
            raise serializers.ValidationError("Invalid offset") from None
        return Response(
            {
                "items": [data(row) for row in rows[offset : offset + 50]],
                "total": rows.count(),
                "can_comment": has_permission(request.user, finding.project, "finding:comment"),
            }
        )

    def post(self, request, id):
        form = CommentInput(data=request.data)
        form.is_valid(raise_exception=True)
        with transaction.atomic():
            finding = finding_for(request.user, id)
            authorize(request.user, finding.project_id, "finding:comment")
            row = FindingComment.objects.create(
                finding=finding, author=request.user, body=form.validated_data["body"]
            )
            AuditEvent.objects.create(
                project=finding.project,
                actor=request.user,
                action="finding.comment_created",
                resource_id=row.id,
            )
        return Response(data(row), status=201)
