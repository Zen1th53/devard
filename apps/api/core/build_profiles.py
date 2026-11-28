"""Versioned, project-owned build commands; captured by jobs before isolated execution."""

from django.db import transaction
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from services.codeql.build_options import validate

from .authorization import authorize, has_permission
from .models import AuditEvent, Project, ProjectBuildProfile
from .services import Conflict


def for_project(project_id, engine):
    row = ProjectBuildProfile.objects.filter(project_id=project_id).first()
    return row.data.get(engine, {}) if row else {}


class Settings(APIView):
    def get(self, request, id):
        project = authorize(request.user, id)
        row = ProjectBuildProfile.objects.filter(project=project).first()
        return Response({"revision": row.revision if row else 0, "data": row.data if row else {}, "can_edit": has_permission(request.user, project, "profile:edit")})

    @transaction.atomic
    def put(self, request, id):
        project = authorize(request.user, id, "profile:edit")
        Project.objects.select_for_update().get(pk=id)
        if set(request.data) != {"revision", "data", "reason"} or type(request.data["revision"]) is not int or not isinstance(request.data["reason"], str) or not 3 <= len(request.data["reason"].strip()) <= 2000:
            raise ValidationError("revision, data and reason required")
        try:
            data = validate(request.data["data"])
        except ValueError as exc:
            raise ValidationError(str(exc)) from None
        row, _ = ProjectBuildProfile.objects.get_or_create(project=project)
        if row.revision != request.data["revision"]:
            raise Conflict("Build profile revision changed")
        row.revision += 1
        row.data = data
        row.history = [*row.history, {"revision": row.revision, "data": data, "reason": request.data["reason"], "actor": str(request.user.pk)}]
        row.save(update_fields=["revision", "data", "history"])
        AuditEvent.objects.create(project=project, actor=request.user, action="build_profile.updated", resource_id=row.pk)
        return self.get(request, id)
