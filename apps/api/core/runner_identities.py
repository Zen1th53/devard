"""Project-scoped worker enrollment, immediate rotation/revocation and safe metadata."""

import hashlib
import re
import secrets

from django.db import transaction
from django.http import Http404
from django.utils import timezone
from rest_framework import serializers
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import authorize, has_permission
from .models import AuditEvent, Project
from .project_views import StrictInput
from .runner_models import RunnerIdentity

SCANNERS = {
    "semgrep",
    "gitleaks",
    "syft",
    "grype",
    "trivy",
    "osv",
    "checkov",
    "nuclei",
    "zap",
    "nikto",
    "sonar",
    "codeql",
}
TOKEN = re.compile(r"^asoc_runner_[A-Za-z0-9_-]{43}$")
ACTIONS = ("credential:write", "source:read", "scan:run:static")


def manager(user, project):
    p = authorize(user, project)
    for action in ACTIONS:
        authorize(user, project, action)
    return p


def usable(row):
    return row is not None and row.revoked_at is None and (not row.pool_id or (row.created_by.is_active and row.created_by.is_superuser)) and all(
        has_permission(row.created_by, row.project, action) for action in ACTIONS
    )


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def authenticate(token, *, lock=False):
    if not isinstance(token, str) or not TOKEN.fullmatch(token):
        raise AuthenticationFailed("Invalid runner identity")
    query = RunnerIdentity.objects.select_related("project", "created_by")
    row = query.filter(token_sha256=digest(token)).first()
    if row is None:
        raise AuthenticationFailed("Invalid runner identity")
    if lock:
        if not row.pool_id:
            Project.objects.select_for_update(no_key=True).get(id=row.project_id)
        row = (
            RunnerIdentity.objects.select_for_update(of=("self",))
            .select_related("project", "created_by")
            .get(id=row.id)
        )
    if row.token_sha256 != digest(token) or not usable(row):
        raise AuthenticationFailed("Runner identity revoked or authority changed")
    return row


def invalidate_attempts(runner, diagnostic):
    from . import execution
    from .runner_models import RunnerAttemptBinding

    ids = RunnerAttemptBinding.objects.filter(
        runner=runner, attempt__status__in=execution.ACTIVE_ATTEMPTS
    ).values_list("attempt_id", flat=True)
    invalidate_ids(list(ids), diagnostic)

    from .tracker_models import SonarSubmission

    SonarSubmission.objects.filter(runner=runner, status="running").update(
        status="interrupted", finished_at=timezone.now()
    )

    from .environment_models import EnvironmentOperation
    EnvironmentOperation.objects.filter(runner=runner, status="running").update(status="failed", finished_at=timezone.now())
    from .dast_models import DastRun

    DastRun.objects.filter(runner=runner, status="running").update(
        status="failed", coverage="partial", diagnostic_code=diagnostic, finished_at=timezone.now()
    )


def invalidate_ids(ids, diagnostic):
    """Caller holds Project lock, then identity when present. Never strand old leases."""
    from . import execution
    from .models import OutboxEvent

    for attempt_id in ids:
        attempt, run = execution.locked_attempt(attempt_id)
        if attempt.status not in execution.ACTIVE_ATTEMPTS or run.status in execution.TERMINAL:
            continue
        attempt.status = "failed"
        attempt.diagnostic_code = diagnostic
        attempt.finished_at = timezone.now()
        attempt.save(update_fields=["status", "diagnostic_code", "finished_at"])
        retry = attempt.attempt_number < attempt.job.max_attempts
        attempt.job.fencing_token += 1
        attempt.job.status = "queued" if retry else "failed"
        attempt.job.coverage = "unknown" if retry else "error"
        attempt.job.save(update_fields=["fencing_token", "status", "coverage"])
        OutboxEvent.objects.create(
            run=run,
            kind="job.attempt",
            payload={
                "job_id": str(attempt.job_id),
                "attempt_id": str(attempt.id),
                "status": "failed",
                "diagnostic_code": diagnostic,
            },
        )
        execution.aggregate_run(run)


def metadata(row):
    return {
        "id": row.id,
        "project_id": row.project_id,
        "name": row.name,
        "revision": row.revision,
        "scanners": row.scanners,
        "created_at": row.created_at,
        "created_by": row.created_by.username,
        "last_seen_at": row.last_seen_at,
        "revoked_at": row.revoked_at,
        "usable": usable(row),
        "pool_id": str(row.pool_id) if row.pool_id else None,
        "paused": row.paused,
        "max_concurrent": row.max_concurrent,
        "active_jobs": __import__("core.runner_pools", fromlist=["in_flight"]).in_flight(row),
    }


class RunnerInput(StrictInput):
    name = serializers.CharField(min_length=1, max_length=100)
    scanners = serializers.ListField(
        child=serializers.ChoiceField(choices=sorted(SCANNERS)),
        min_length=1,
        max_length=len(SCANNERS),
    )

    def validate_scanners(self, value):
        if len(set(value)) != len(value):
            raise serializers.ValidationError("Duplicate scanner capability")
        return sorted(value)


class Runners(APIView):
    def get(self, request, id):
        p = authorize(request.user, id, "run:read")
        return Response(
            {
                "results": [
                    metadata(r)
                    for r in RunnerIdentity.objects.filter(project=p)
                    .select_related("project", "created_by")
                    .order_by("-created_at")
                ],
                "can_manage": all(has_permission(request.user, p, a) for a in ACTIONS),
            }
        )

    def post(self, request, id):
        manager(request.user, id)
        data = RunnerInput(data=request.data)
        data.is_valid(raise_exception=True)
        raw = "asoc_runner_" + secrets.token_urlsafe(32)
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(id=id)
            manager(request.user, id)
            from . import execution
            from .models import JobAttempt

            legacy = JobAttempt.objects.filter(
                job__run__project_id=id,
                status__in=execution.ACTIVE_ATTEMPTS,
                runnerattemptbinding__isnull=True,
            ).values_list("id", flat=True)
            invalidate_ids(list(legacy), "runner_enrollment_required")
            row = RunnerIdentity.objects.create(
                project_id=id,
                created_by=request.user,
                token_sha256=digest(raw),
                **data.validated_data,
            )
            AuditEvent.objects.create(
                project_id=id, actor=request.user, action="runner.enrolled", resource_id=row.id
            )
        response = Response({"runner": metadata(row), "token": raw}, status=201)
        response["Cache-Control"] = "no-store"
        return response


class Rotate(APIView):
    def post(self, request, id, runner_id):
        manager(request.user, id)
        if request.data:
            raise serializers.ValidationError("No fields accepted")
        raw = "asoc_runner_" + secrets.token_urlsafe(32)
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(id=id)
            manager(request.user, id)
            row = (
                RunnerIdentity.objects.select_for_update()
                .filter(id=runner_id, project_id=id)
                .first()
            )
            if row is None:
                raise Http404
            if row.pool_id:
                from .system_admin import require_admin
                require_admin(request.user)
            if row.revoked_at is not None:
                raise serializers.ValidationError("Revoked runners cannot be reactivated")
            invalidate_attempts(row, "runner_credential_rotated")
            row.token_sha256 = digest(raw)
            row.revision += 1
            row.created_by = request.user
            row.save(update_fields=["token_sha256", "revision", "created_by"])
            AuditEvent.objects.create(
                project_id=id, actor=request.user, action="runner.rotated", resource_id=row.id
            )
        response = Response({"runner": metadata(row), "token": raw})
        response["Cache-Control"] = "no-store"
        return response


class Revoke(APIView):
    def post(self, request, id, runner_id):
        manager(request.user, id)
        if request.data:
            raise serializers.ValidationError("No fields accepted")
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(id=id)
            manager(request.user, id)
            row = (
                RunnerIdentity.objects.select_for_update()
                .filter(id=runner_id, project_id=id)
                .first()
            )
            if row is None:
                raise Http404
            if row.pool_id:
                from .system_admin import require_admin
                require_admin(request.user)
            if row.revoked_at is None:
                invalidate_attempts(row, "runner_identity_revoked")
                row.revoked_at = timezone.now()
                row.revision += 1
                row.save(update_fields=["revoked_at", "revision"])
                AuditEvent.objects.create(
                    project_id=id, actor=request.user, action="runner.revoked", resource_id=row.id
                )
        return Response(metadata(row))
