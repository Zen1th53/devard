"""Full comparable scan proof. Unknown ZIP lineage and incomplete scans never close findings."""

import hashlib
import json

from django.db import transaction
from django.http import Http404
from rest_framework import serializers
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import accessible_projects, authorize
from .finding_lifecycle_models import (
    FindingContextState,
    FindingLifecycleEvent,
    FindingReconciliation,
)
from .models import AuditEvent, CICheck, Finding, Occurrence, Project, ScanRun, TriageDecision

TERMINAL = {"completed", "partial", "failed", "cancelled", "timed_out"}
SCANNERS = {"semgrep", "gitleaks", "grype", "codeql"}


def digest(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def lineage(source):
    if source.get("kind") != "gitlab" or source.get("merge_request"):
        return None
    fields = ["kind", "instance_url", "remote_project_id", "repository_path", "ref"]
    if (
        any(source.get(k) in (None, "") for k in fields)
        or not source.get("commit_sha")
        or not source.get("tree_sha")
    ):
        return None
    return {k: source[k] for k in fields}


def run_lineage(run, source=None):
    # Tags are immutable release artifacts, not branch progress. Do not let a tag
    # and a branch with the same text share a remediation baseline.
    check = CICheck.objects.filter(source_import__run=run).first()
    if check and (
        check.context.get("source") == "tag_push" or check.context.get("ref_type") == "tag"
    ):
        return None
    return lineage(source if source is not None else run.snapshot.origin)


def full(run):
    jobs = list(run.jobs.all())
    return (
        run.status == "completed"
        and run.coverage == "complete"
        and run.finished_at is not None
        and run.profile.get("analysis_scope", "full") == "full"
        and run.profile.get("diff_only", False) is False
        and bool(jobs)
        and all(j.status == "succeeded" and j.coverage == "complete" for j in jobs)
        and any(j.required for j in jobs)
    )


def scope(run, job):
    return digest(
        {
            "run_profile": run.profile,
            "scanner": job.scanner,
            "required": job.required,
            "scanner_profile": job.profile,
        }
    )


def previous(run, job, source_scope):
    # Bounded, conservative lookup: failure to find a baseline means no absence proof.
    candidates = (
        ScanRun.objects.filter(
            project_id=run.project_id,
            status="completed",
            coverage="complete",
            created_at__lt=run.created_at,
            snapshot__origin__kind="gitlab",
            snapshot__origin__instance_url=source_scope["instance_url"],
            snapshot__origin__remote_project_id=source_scope["remote_project_id"],
            snapshot__origin__repository_path=source_scope["repository_path"],
            snapshot__origin__ref=source_scope["ref"],
        )
        .select_related("snapshot")
        .prefetch_related("jobs")
        .order_by("-created_at", "-id")[:100]
    )
    for candidate in candidates:
        if not full(candidate) or run_lineage(candidate) != source_scope:
            continue
        prior = next(
            (j for j in candidate.jobs.all() if j.scanner == job.scanner and j.required), None
        )
        if prior and scope(candidate, prior) == scope(run, job):
            return candidate
    return None


def ids_for(run, scanner):
    return set(
        Occurrence.objects.filter(
            observation__attempt__job__run=run, observation__attempt__job__scanner=scanner
        ).values_list("finding_id", flat=True)
    )


def global_resolvable(finding):
    if finding.ambiguous:
        return False
    states = {
        (s.lineage_sha256, s.scanner, s.scope_sha256): s.status
        for s in FindingContextState.objects.filter(finding=finding)
    }
    rows = Occurrence.objects.filter(finding=finding).select_related(
        "snapshot", "observation__attempt__job__run"
    )
    found = False
    for occurrence in rows:
        job = occurrence.observation.attempt.job
        source_scope = run_lineage(job.run, occurrence.snapshot.origin)
        if source_scope is None:
            return False
        if states.get((digest(source_scope), job.scanner, scope(job.run, job))) != "resolved":
            return False
        found = True
    return found


def project_status(finding, desired, run):
    if desired == "resolved":
        if finding.status == "resolved" or not global_resolvable(finding):
            return
    elif desired == "reopened":
        if finding.status != "resolved" or finding.ambiguous:
            return
        latest = TriageDecision.objects.filter(finding=finding).order_by("-revision").first()
        if latest and latest.status == "resolved" and latest.created_at > run.created_at:
            return
    finding.status = desired
    finding.triage_revision += 1
    finding.save(update_fields=["status", "triage_revision"])
    AuditEvent.objects.create(
        project=run.project,
        actor=run.created_by,
        action="finding.auto_" + desired,
        resource_id=finding.id,
    )


def transition(state, run, desired, reason):
    old = state.status
    if old == desired:
        return 0
    state.status = desired
    state.revision += 1
    state.fixed_in_run = run if desired == "resolved" else None
    state.save(update_fields=["status", "revision", "fixed_in_run"])
    event = FindingLifecycleEvent.objects.create(
        context=state, run=run, previous_status=old, status=desired, reason=reason
    )
    AuditEvent.objects.create(
        project=run.project,
        actor=run.created_by,
        action="finding.context_" + desired,
        resource_id=event.id,
    )
    return 1


@transaction.atomic
def reconcile_run(run):
    """Call after aggregate_run while finalize holds its run lock; safe to repeat."""
    if run.status not in TERMINAL:
        return None
    Project.objects.select_for_update(no_key=True).get(id=run.project_id)
    existing = FindingReconciliation.objects.filter(run=run).first()
    if existing:
        return existing
    source_scope = run_lineage(run)
    if not source_scope or not full(run):
        return FindingReconciliation.objects.create(
            run=run,
            status="skipped",
            code="unknown_lineage" if not source_scope else "incomplete_or_diff_scope",
        )
    line = digest(source_scope)
    changes = 0
    baselines = []
    for job in run.jobs.all():
        if job.scanner not in SCANNERS or not job.required:
            continue
        # Secret fingerprints are keyed. A key rotation can look like removal plus
        # a new finding; absence is not comparable without a captured key identity.
        if job.scanner == "gitleaks" and not job.profile.get("fingerprint_key_id"):
            continue
        compare = scope(run, job)
        # A newer clean run may have no states at all, so also inspect completed markers.
        newer = ScanRun.objects.filter(
            project_id=run.project_id,
            created_at__gt=run.created_at,
            findingreconciliation__status="completed",
            profile=run.profile,
            snapshot__origin__kind="gitlab",
            snapshot__origin__instance_url=source_scope["instance_url"],
            snapshot__origin__remote_project_id=source_scope["remote_project_id"],
            snapshot__origin__repository_path=source_scope["repository_path"],
            snapshot__origin__ref=source_scope["ref"],
            jobs__scanner=job.scanner,
            jobs__required=True,
            jobs__profile=job.profile,
        ).exists()
        # An older job completing late must not replace a newer checked baseline.
        if (
            newer
            or FindingContextState.objects.filter(
                finding__project=run.project,
                lineage_sha256=line,
                scanner=job.scanner,
                scope_sha256=compare,
                last_checked_run__created_at__gt=run.created_at,
            ).exists()
        ):
            continue
        baseline = previous(run, job, source_scope)
        if baseline:
            baselines.append(str(baseline.id))
            for finding_id in ids_for(baseline, job.scanner):
                FindingContextState.objects.get_or_create(
                    finding_id=finding_id,
                    lineage_sha256=line,
                    scanner=job.scanner,
                    scope_sha256=compare,
                    defaults={
                        "source_scope": source_scope,
                        "first_seen_run": baseline,
                        "last_seen_run": baseline,
                        "last_checked_run": baseline,
                    },
                )
        present = ids_for(run, job.scanner)
        for finding_id in present:
            state, created = FindingContextState.objects.get_or_create(
                finding_id=finding_id,
                lineage_sha256=line,
                scanner=job.scanner,
                scope_sha256=compare,
                defaults={
                    "source_scope": source_scope,
                    "first_seen_run": run,
                    "last_seen_run": run,
                    "last_checked_run": run,
                },
            )
            if not created and state.status == "resolved":
                changes += transition(
                    state,
                    run,
                    "reopened",
                    "Finding reappeared in a full comparable scan of the same source lineage and scanner scope",
                )
            state.last_seen_run = state.last_checked_run = run
            state.save(update_fields=["last_seen_run", "last_checked_run"])
            project_status(state.finding, "reopened", run)
        if baseline:
            absent = (
                FindingContextState.objects.filter(
                    finding__project=run.project,
                    lineage_sha256=line,
                    scanner=job.scanner,
                    scope_sha256=compare,
                )
                .exclude(finding_id__in=present)
                .select_related("finding")
            )
            for state in absent:
                if state.finding.ambiguous:
                    continue
                changes += transition(
                    state,
                    run,
                    "resolved",
                    "Finding absent from a successful full comparable scan with identical scanner/rules/profile scope",
                )
                state.last_checked_run = run
                state.save(update_fields=["last_checked_run"])
                project_status(state.finding, "resolved", run)
    result = FindingReconciliation.objects.create(
        run=run,
        status="completed",
        code="compared" if baselines else "baseline_created",
        baseline_run_ids=sorted(set(baselines)),
        changes=changes,
    )
    AuditEvent.objects.create(
        project=run.project,
        actor=run.created_by,
        action="finding.lifecycle_reconciled",
        resource_id=result.id,
    )
    return result


def metadata(state):
    return {
        "id": state.id,
        "scanner": state.scanner,
        "source_scope": state.source_scope,
        "scope_sha256": state.scope_sha256,
        "status": state.status,
        "revision": state.revision,
        "first_seen_run_id": state.first_seen_run_id,
        "last_seen_run_id": state.last_seen_run_id,
        "last_checked_run_id": state.last_checked_run_id,
        "fixed_in_run_id": state.fixed_in_run_id,
    }


class Lifecycle(APIView):
    def get(self, request, id):
        finding = Finding.objects.filter(
            id=id, project__in=accessible_projects(request.user)
        ).first()
        if finding is None:
            raise Http404
        states = FindingContextState.objects.filter(finding=finding).order_by("-created_at")[:100]
        events = (
            FindingLifecycleEvent.objects.filter(context__finding=finding)
            .select_related("context")
            .order_by("-created_at")[:100]
        )
        return Response(
            {
                "contexts": [metadata(s) for s in states],
                "events": [
                    {
                        "id": e.id,
                        "context_id": e.context_id,
                        "run_id": e.run_id,
                        "previous_status": e.previous_status,
                        "status": e.status,
                        "reason": e.reason,
                        "created_at": e.created_at,
                    }
                    for e in events
                ],
            }
        )


class Reconcile(APIView):
    def post(self, request, id):
        run = (
            ScanRun.objects.filter(id=id, project__in=accessible_projects(request.user))
            .select_related("snapshot")
            .first()
        )
        if run is None:
            raise Http404
        authorize(request.user, run.project_id, "finding:triage")
        if request.data:
            raise serializers.ValidationError("No fields accepted")
        if run.status not in TERMINAL:
            raise serializers.ValidationError("Scan is not finished")
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(id=run.project_id)
            run = ScanRun.objects.select_for_update().select_related("snapshot").get(id=run.id)
            authorize(request.user, run.project_id, "finding:triage")
            row = reconcile_run(run)
        return Response(
            {
                "id": row.id,
                "status": row.status,
                "code": row.code,
                "baseline_run_ids": row.baseline_run_ids,
                "changes": row.changes,
            }
        )
