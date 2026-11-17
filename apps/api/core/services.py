import hashlib
import json
import tempfile
import uuid
from pathlib import Path

from django.conf import settings
from django.db import transaction
from django.http import Http404
from rest_framework.exceptions import APIException, ValidationError

from .archive import InvalidArchive, Limits, inspect_zip
from .authorization import accessible_projects, authorize  # noqa: F401
from .models import (
    AuditEvent,
    OutboxEvent,
    Project,
    ScannerJob,
    ScanRun,
    SourceSnapshot,
)
from .profile import active_profile, gitleaks_profile, inventory_profile
from .storage import store


class Conflict(APIException):
    status_code = 409
    default_detail = "Idempotency key is already bound to another request"


def upload_snapshot(user, project_id, upload):
    project = authorize(user, project_id, "source:read")
    root = Path(settings.ARTIFACT_ROOT)
    quarantine = root / "quarantine"
    quarantine.mkdir(parents=True, exist_ok=True, mode=0o700)
    key = f"snapshots/{uuid.uuid4().hex}.zip"
    stored = False
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=quarantine, delete=False) as target:
            temporary = Path(target.name)
            digest = hashlib.sha256()
            size = 0
            for chunk in upload.chunks():
                size += len(chunk)
                if size > Limits().compressed:
                    raise ValidationError("Upload size limit exceeded")
                digest.update(chunk)
                target.write(chunk)
        try:
            manifest = inspect_zip(temporary)
        except InvalidArchive as exc:
            raise ValidationError(exc.details or str(exc)) from exc
        store().put_file(key, temporary)
        stored = True
        with transaction.atomic():
            # Recheck access after potentially lengthy validation.
            authorize(user, project_id, "source:read")
            snapshot = SourceSnapshot.objects.create(
                project=project,
                uploaded_by=user,
                archive_sha256=digest.hexdigest(),
                object_key=key,
                manifest=manifest,
            )
            AuditEvent.objects.create(
                project=project, actor=user, action="snapshot.created", resource_id=snapshot.id
            )
        return snapshot
    except BaseException:
        if stored:
            store().delete(key)
        raise
    finally:
        if temporary:
            temporary.unlink(missing_ok=True)


def create_run(user, project_id, snapshot_id, key):
    if not key or len(key) > 128:
        raise ValidationError("Idempotency-Key required, maximum 128 characters")
    request_hash = hashlib.sha256(
        json.dumps({"snapshot_id": str(snapshot_id)}, sort_keys=True).encode()
    ).hexdigest()
    with transaction.atomic():
        authorize(user, project_id, "scan:run:static")
        # Serialize creation within a project, including concurrent key replays.
        project = Project.objects.select_for_update().get(id=project_id)
        previous = ScanRun.objects.filter(project=project, idempotency_key=key).first()
        if previous:
            if previous.created_by_id != user.id or previous.request_sha256 != request_hash:
                raise Conflict()
            return previous, False
        snapshot = SourceSnapshot.objects.filter(project=project, id=snapshot_id).first()
        if snapshot is None:
            raise Http404
        profile = active_profile()
        secrets_profile = gitleaks_profile() if profile else None
        sbom_profile = inventory_profile("syft") if profile else None
        vulnerability_profile = inventory_profile("grype") if sbom_profile else None
        if settings.ORCHESTRATION not in {"legacy", "temporal"}:
            raise ValidationError("Unknown orchestration backend")
        temporal = settings.ORCHESTRATION == "temporal" and bool(profile)
        run = ScanRun.objects.create(
            orchestration="temporal" if temporal else "legacy",
            project=project,
            snapshot=snapshot,
            created_by=user,
            idempotency_key=key,
            request_sha256=request_hash,
            profile=profile or {"id": "python-semgrep-local-v1", "runtime_ready": False},
            status="preparing" if temporal else ("queued" if profile else "pending"),
        )
        # Pending until a verified image/rules profile is configured; no fake progress.
        ScannerJob.objects.create(
            run=run,
            profile=profile or {},
            max_attempts=2,
            status="blocked" if temporal or not profile else "queued",
        )
        if secrets_profile:
            ScannerJob.objects.create(
                run=run,
                scanner="gitleaks",
                profile=secrets_profile,
                max_attempts=2,
                status="blocked" if temporal else "queued",
            )
        if sbom_profile:
            sbom_job = ScannerJob.objects.create(
                run=run,
                scanner="syft",
                profile=sbom_profile,
                max_attempts=2,
                status="blocked" if temporal else "queued",
            )
        if vulnerability_profile:
            ScannerJob.objects.create(
                run=run,
                scanner="grype",
                depends_on=sbom_job,
                profile=vulnerability_profile,
                max_attempts=2,
                status="blocked",
            )
        OutboxEvent.objects.create(run=run, kind="run.created", payload={"status": run.status})
        AuditEvent.objects.create(
            project=project, actor=user, action="run.created", resource_id=run.id
        )
        return run, True
