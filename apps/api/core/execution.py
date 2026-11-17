"""Stage-0 queue, lease fencing and transactional ingestion."""

import hashlib
import json
import uuid
import zipfile
from collections import Counter
from datetime import timedelta
from pathlib import Path

from django.conf import settings
from django.core import signing
from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from rest_framework.exceptions import ValidationError

from scanners.adapters.semgrep.languages import supported
from scanners.adapters.semgrep.parser import PARSER_VERSION, ParseError, parse

from .models import (
    Artifact,
    AuditEvent,
    Evidence,
    Finding,
    JobAttempt,
    Observation,
    Occurrence,
    OutboxEvent,
    Project,
    ScannerJob,
    ScanRun,
)
from .services import Conflict, authorize
from .storage import MAX_REPORT, MAX_SOURCE, read_bytes, seekable, store

TERMINAL = {"completed", "partial", "failed", "cancelled", "timed_out"}


def event(run, status, coverage=None):
    run.status = status
    if coverage:
        run.coverage = coverage
    if status == "running" and run.started_at is None:
        run.started_at = timezone.now()
    if status in TERMINAL:
        run.finished_at = timezone.now()
    run.save(update_fields=["status", "coverage", "started_at", "finished_at"])
    OutboxEvent.objects.create(run=run, kind="run.state", payload={"status": status})


def lease(runner_id):
    reap_expired()
    with transaction.atomic():
        run = (
            ScanRun.objects.select_for_update(skip_locked=True)
            .filter(status="queued")
            .order_by("created_at")
            .first()
        )
        if run is None:
            return None
        job = ScannerJob.objects.select_for_update().get(run=run)
        if job.status != "queued" or JobAttempt.objects.filter(job=job).exists():
            return None
        job.fencing_token += 1
        job.status = "running"
        job.save()
        now = timezone.now()
        attempt = JobAttempt.objects.create(
            job=job,
            runner_id=runner_id,
            fencing_token=job.fencing_token,
            lease_expires_at=now + timedelta(seconds=60),
            hard_deadline=now + timedelta(seconds=300),
        )
        event(run, "running")
        token = signing.dumps(
            {"attempt": str(attempt.id), "runner": runner_id, "fence": attempt.fencing_token},
            salt="runner-job",
        )
        return {
            "attempt_id": str(attempt.id),
            "job_id": str(job.id),
            "run_id": str(run.id),
            "fencing_token": attempt.fencing_token,
            "capability": token,
            "hard_deadline": attempt.hard_deadline.isoformat(),
            "archive_sha256": run.snapshot.archive_sha256,
            "profile": run.profile,
        }


def locked_attempt(attempt_id):
    # All mutations lock run before attempt to serialize finalize/cancel/reaper.
    attempt = JobAttempt.objects.select_related("job__run__snapshot").get(id=attempt_id)
    run = ScanRun.objects.select_for_update().get(id=attempt.job.run_id)
    attempt = JobAttempt.objects.select_for_update().select_related("job").get(id=attempt_id)
    return attempt, run


def check_live(attempt, run):
    now = timezone.now()
    if (
        run.status in TERMINAL
        or attempt.lease_expires_at <= now
        or attempt.hard_deadline <= now
        or attempt.fencing_token != attempt.job.fencing_token
    ):
        raise Conflict("Attempt is expired or revoked")


def heartbeat(attempt_id):
    with transaction.atomic():
        attempt, run = locked_attempt(attempt_id)
        check_live(attempt, run)
        if attempt.status == "leased":
            attempt.status = "running"
        attempt.lease_expires_at = min(
            timezone.now() + timedelta(seconds=60), attempt.hard_deadline
        )
        attempt.save(update_fields=["lease_expires_at", "status"])
        return {"status": run.status}


def sources_for(snapshot):
    result = {}
    with (
        seekable(snapshot.object_key, MAX_SOURCE) as source_archive,
        zipfile.ZipFile(source_archive) as archive,
    ):
        import unicodedata

        names = {unicodedata.normalize("NFC", item.filename): item for item in archive.infolist()}
        for item in snapshot.manifest:
            if supported(item["path"]):
                content = archive.read(names[item["path"]])
                if hashlib.sha256(content).hexdigest() != item["sha256"]:
                    raise ParseError("snapshot_hash")
                result[item["path"]] = content
    return result


def store_report(attempt_id, content):
    from scanners.adapters.semgrep.parser import MAX_REPORT

    if len(content) > MAX_REPORT:
        raise ValidationError("Report too large")
    with transaction.atomic():
        attempt, run = locked_attempt(attempt_id)
        check_live(attempt, run)
        attempt.status = "collecting"
        attempt.save(update_fields=["status"])
        digest = hashlib.sha256(content).hexdigest()
        prior = Artifact.objects.filter(attempt=attempt).first()
        if prior:
            if prior.sha256 != digest:
                raise Conflict("A different report is already uploaded")
            return prior
        key = f"reports/{uuid.uuid4().hex}.json"
        import tempfile

        temporary_root = Path(settings.ARTIFACT_ROOT) / "quarantine"
        temporary_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        with tempfile.NamedTemporaryFile(dir=temporary_root) as temporary:
            temporary.write(content)
            temporary.flush()
            stored = False
            try:
                store().put_file(key, Path(temporary.name))
                stored = True
                return Artifact.objects.create(
                    attempt=attempt, object_key=key, sha256=digest, size=len(content)
                )
            except BaseException:
                if stored:
                    store().delete(key)
                raise


def finalize(attempt_id, payload):
    if (
        not isinstance(payload, dict)
        or set(payload) != {"exit_code", "outcome"}
        or type(payload["exit_code"])
        not in (
            int,
            type(None),
        )
    ):
        raise ValidationError("Expected exit_code and outcome")
    if payload["outcome"] not in {"completed", "failed", "timed_out"}:
        raise ValidationError("Invalid outcome")
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    with transaction.atomic():
        attempt, run = locked_attempt(attempt_id)
        if attempt.finalize_sha256:
            if attempt.finalize_sha256 != digest:
                raise Conflict("Conflicting finalize")
            return {"status": run.status, "run_id": str(run.id)}
        check_live(attempt, run)
        artifact = Artifact.objects.filter(attempt=attempt).first()
        outcome = payload["outcome"]
        parsed, coverage = [], "error"
        diagnostic = ""
        if outcome == "completed":
            event(run, "processing")
            try:
                if not artifact or payload["exit_code"] not in (0, 1):
                    raise ParseError("execution_error")
                report = read_bytes(artifact.object_key, MAX_REPORT)
                if hashlib.sha256(report).hexdigest() != artifact.sha256:
                    raise ParseError("report_hash")
                parsed, coverage = parse(
                    report, sources_for(run.snapshot), run.profile["scanner_version"]
                )
            except (ParseError, OSError, ValueError, zipfile.BadZipFile):
                outcome = "failed"
                diagnostic = "report_validation_failed"
        Project.objects.select_for_update().get(id=run.project_id)
        identities = Counter((x["rule_id"], x["path"], x["context_sha256"]) for x in parsed)
        for item in parsed:
            identity = (item["rule_id"], item["path"], item["context_sha256"])
            fingerprint = hashlib.sha256(
                json.dumps([str(run.project_id), *identity], separators=(",", ":")).encode()
            ).hexdigest()
            ambiguous = identities[identity] > 1
            candidates = Finding.objects.filter(
                project_id=run.project_id, fingerprint=fingerprint, ambiguous=False
            )
            finding = candidates.first() if not ambiguous and candidates.count() == 1 else None
            if finding is None:
                finding = Finding.objects.create(
                    project_id=run.project_id,
                    title=item["title"],
                    rule_id=item["rule_id"],
                    path=item["path"],
                    severity=item["severity"],
                    fingerprint=fingerprint,
                    ambiguous=ambiguous,
                )
            else:
                finding.save(update_fields=["last_seen"])
            observation = Observation.objects.create(
                attempt=attempt,
                artifact=artifact,
                result_index=item["result_index"],
                original_severity=item["original_severity"],
                location={
                    k: item[k]
                    for k in ("path", "start_line", "end_line", "rule_id", "context_sha256")
                },
                provenance={
                    "scanner": "semgrep",
                    "engine": "OSS",
                    "scanner_version": run.profile["scanner_version"],
                    "image": run.profile["image"],
                    "rules_sha256": run.profile["rules_sha256"],
                    "parser_version": PARSER_VERSION,
                    "archive_sha256": run.snapshot.archive_sha256,
                    "report_sha256": artifact.sha256,
                    "run_id": str(run.id),
                    "job_id": str(attempt.job_id),
                    "attempt_id": str(attempt.id),
                    "snapshot_id": str(run.snapshot_id),
                },
            )
            Occurrence.objects.create(
                finding=finding, observation=observation, snapshot=run.snapshot
            )
            Evidence.objects.create(observation=observation, snippet=item["snippet"])
        status = (
            ("completed" if coverage == "complete" else "partial")
            if outcome == "completed"
            else outcome
        )
        event(run, status, coverage)
        attempt.status = "succeeded" if outcome == "completed" else outcome
        attempt.finalize_sha256 = digest
        attempt.exit_code = payload["exit_code"]
        attempt.diagnostic_code = diagnostic or ("runner_error" if outcome == "failed" else "")
        attempt.finished_at = timezone.now()
        attempt.save(
            update_fields=[
                "status",
                "finalize_sha256",
                "exit_code",
                "diagnostic_code",
                "finished_at",
            ]
        )
        attempt.job.status = attempt.status
        attempt.job.save(update_fields=["status"])
        return {"status": run.status, "run_id": str(run.id)}


def reap_expired():
    now = timezone.now()
    ids = (
        JobAttempt.objects.filter(Q(lease_expires_at__lte=now) | Q(hard_deadline__lte=now))
        .exclude(job__run__status__in=TERMINAL)
        .values_list("id", flat=True)
    )
    for attempt_id in list(ids):
        with transaction.atomic():
            attempt, run = locked_attempt(attempt_id)
            if run.status not in TERMINAL and (
                attempt.lease_expires_at <= now or attempt.hard_deadline <= now
            ):
                event(run, "timed_out", "error")
                attempt.status = "timed_out"
                attempt.finished_at = timezone.now()
                attempt.save(update_fields=["status", "finished_at"])
                attempt.job.status = "timed_out"
                attempt.job.save(update_fields=["status"])


def cancel(user, run_id):
    with transaction.atomic():
        run = ScanRun.objects.select_for_update().get(id=run_id)
        authorize(user, run.project_id, "scan:run:static")
        if run.status not in TERMINAL:
            event(run, "cancelled", "partial")
            ScannerJob.objects.filter(run=run).update(status="cancelled")
            JobAttempt.objects.filter(job__run=run).update(
                status="cancelled", finished_at=timezone.now()
            )
            AuditEvent.objects.create(
                project=run.project, actor=user, action="run.cancelled", resource_id=run.id
            )
        return run
