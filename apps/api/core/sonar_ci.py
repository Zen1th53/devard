"""Bind one CI submission and its exact SonarQube analysis to a scan run."""

import uuid
from datetime import timedelta

from django.utils import timezone

from . import sonar_execution as execution
from .integration_http import RemoteMissing, Unavailable, read_json
from .models import AuditEvent
from .sonar import summary
from .tracker_models import SonarSubmission


def schedule(run, context=None):
    """Called inside CI run creation, before the run is visible to clients or workers."""
    config = execution.binding(run.project)
    if not config or "submission" not in config:
        return
    if not any(row["path"].endswith(".py") for row in run.snapshot.manifest):
        skipped = set(run.profile.get("ci_not_applicable", []))
        run.profile = {**run.profile, "ci_not_applicable": sorted(skipped | {"sonar"})}
        run.save(update_fields=["profile"])
        return
    source_ref = run.snapshot.origin["ref"]
    context = context or {}
    if context.get("source") == "merge_request_event":
        ci_ref = f"refs/merge-requests/{context['mr_iid']}/head"
    elif context.get("ref_type") == "tag":
        ci_ref = "refs/tags/" + source_ref
    else:
        ci_ref = "refs/heads/" + source_ref
    opts = execution.options(run, ci_ref)
    pending = {"state": "pending", "ci_ref": ci_ref}
    evidence = pending
    if not opts:
        evidence = {"state": "error", "reason": "sonar_binding_mismatch"}
    job, created = SonarSubmission.objects.get_or_create(
        run=run,
        request_key=uuid.uuid5(run.id, "asoc/ci/sonar"),
        defaults={
            "requested_by": run.created_by,
            "binding_hash": execution.fingerprint(opts),
            "status": "queued" if evidence == pending else "rejected",
            "ci_evidence": evidence,
        },
    )
    if created:
        AuditEvent.objects.create(
            project=run.project,
            actor=run.created_by,
            action="sonar.ci_requested",
            resource_id=job.id,
        )


def capture(run):
    return (
        SonarSubmission.objects.filter(run=run, ci_evidence__isnull=False)
        .values_list("ci_evidence", flat=True)
        .first()
    )


def inspect_report(job):
    ci_ref = (job.ci_evidence or {}).get("ci_ref")
    opts = execution.options(job.run, ci_ref)
    if not opts or job.binding_hash != execution.fingerprint(opts):
        return {"state": "error", "reason": "sonar_binding_changed"}
    cfg = execution.effective_binding(job.run, ci_ref)
    task = read_json(cfg, "/api/ce/task", {"id": job.ce_task_id})["task"]
    if (task["id"], task["componentKey"], task["type"]) != (
        job.ce_task_id,
        opts["project_key"],
        "REPORT",
    ):
        return {"state": "error", "reason": "sonar_task_mismatch"}
    if task["status"] in {"PENDING", "IN_PROGRESS"}:
        return None
    if task["status"] != "SUCCESS" or not execution.NAME.fullmatch(str(task.get("analysisId", ""))):
        return {"state": "error", "reason": "sonar_analysis_failed"}
    result = summary(cfg, job.run.snapshot.origin, analysis_id=task["analysisId"])
    if result["state"] != "found":
        return {"state": "error", "reason": "sonar_revision_unverified"}
    return {**result, "ce_task_id": job.ce_task_id, "submission_id": str(job.id)}


def poll(run):
    execution.reap(run.project)
    job = SonarSubmission.objects.filter(run=run, ci_evidence__state="pending").first()
    if not job:
        return True
    evidence = None
    if job.created_at < timezone.now() - timedelta(minutes=20):
        SonarSubmission.objects.filter(pk=job.pk, status__in=execution.ACTIVE).update(
            status="expired", finished_at=timezone.now()
        )
        evidence = {"state": "error", "reason": "sonar_timeout"}
    elif job.status in execution.ACTIVE:
        return False
    elif job.status == "submitted":
        try:
            evidence = inspect_report(job)
        except (RemoteMissing, Unavailable):
            return False  # Retry transient failures up to the original submission deadline.
        except (KeyError, TypeError, ValueError):
            evidence = {"state": "error", "reason": "sonar_invalid_receipt"}
    else:
        evidence = {"state": "error", "reason": "sonar_submission_" + job.status}
    if evidence is None:
        return False
    SonarSubmission.objects.filter(pk=job.pk, ci_evidence__state="pending").update(
        ci_evidence={**job.ci_evidence, **evidence}
    )
    return True


def decision(evidence):
    if evidence is None:
        return "pass", ""
    if evidence.get("state") == "pending":
        return "pending", "sonar_pending"
    if evidence.get("state") == "found":
        if evidence.get("status") == "OK":
            return "pass", ""
        if evidence.get("status") in {"WARN", "ERROR"}:
            return "fail", "sonar_quality_gate_failed"
    return "error", evidence.get("reason", "sonar_quality_gate_unknown")
