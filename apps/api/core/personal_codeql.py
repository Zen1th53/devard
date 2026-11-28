from django.conf import settings
from django.db import transaction
from django.http import JsonResponse
from django.shortcuts import get_object_or_404
from rest_framework import serializers
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from services.codeql.languages import languages_for, uncovered_languages

from .authorization import authorize
from .models import PersonalCodeQLJob, SourceSnapshot


def permitted(user, project):
    return (
        str(user.pk) == settings.CODEQL_PERSONAL_OWNER
        and str(project.pk) in settings.CODEQL_PERSONAL_PROJECTS
        and user.is_active
    )


def summary(job):
    return {
        "id": str(job.id),
        "snapshot_id": str(job.snapshot_id),
        "commit_sha": job.snapshot.origin.get("commit_sha"),
        "status": job.status,
        "created_at": job.created_at,
        "findings": job.findings,
        "diagnostic": job.diagnostic,
    }


class Jobs(APIView):
    def get(self, request, id):
        project = authorize(request.user, id)
        enabled = permitted(request.user, project)
        jobs = []
        if enabled:
            authorize(request.user, id, "source:read")
            history = (
                PersonalCodeQLJob.objects.filter(snapshot__project=project, owner=request.user)
                .select_related("snapshot")
                .defer("report", "snapshot__manifest")
            )
            if "snapshot_id" in request.query_params:
                history = history.filter(
                    snapshot_id=serializers.UUIDField().run_validation(
                        request.query_params["snapshot_id"]
                    )
                )
            jobs = [summary(job) for job in history.order_by("-created_at")[:30]]
        return Response({"enabled": enabled, "jobs": jobs})

    @transaction.atomic
    def post(self, request, id):
        project = authorize(request.user, id, "scan:run:static")
        authorize(request.user, id, "source:read")
        if not permitted(request.user, project):
            raise PermissionDenied()
        if set(request.data) != {"snapshot_id"}:
            raise ValidationError("Укажите снимок проекта")
        pk = serializers.UUIDField().run_validation(request.data["snapshot_id"])
        snapshot = get_object_or_404(
            SourceSnapshot.objects.select_for_update(), pk=pk, project=project
        )
        if not languages_for(snapshot.manifest):
            skipped = uncovered_languages(snapshot.manifest)
            if skipped:
                raise ValidationError("Профиль CodeQL неприменим к исходникам " + ", ".join(skipped))
            raise ValidationError("В снимке нет поддерживаемых CodeQL исходников")
        job = PersonalCodeQLJob.objects.filter(
            owner=request.user, snapshot=snapshot, status__in=["queued", "running"]
        ).first()
        if job:
            return Response(summary(job))
        from .build_profiles import for_project
        from .codeql_ci import profile_for

        job = PersonalCodeQLJob.objects.create(owner=request.user, snapshot=snapshot, profile=profile_for(snapshot.manifest, for_project(project.id, "codeql")))
        return Response(summary(job), status=201)


class Report(APIView):
    def get(self, request, id, job_id):
        project = authorize(request.user, id, "source:read")
        if not permitted(request.user, project):
            raise PermissionDenied()
        job = get_object_or_404(
            PersonalCodeQLJob,
            pk=job_id,
            owner=request.user,
            snapshot__project=project,
            status="completed",
        )
        response = JsonResponse(job.report)
        response["Content-Disposition"] = f'attachment; filename="codeql-{job.id}.sarif"'
        response["Cache-Control"] = "private, no-store"
        return response
