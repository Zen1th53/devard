"""Lifecycle proof fixtures isolate comparison; scanner E2E is verified separately."""

import copy
import uuid
from datetime import timedelta

import pytest
from core import execution
from core import finding_lifecycle as lifecycle
from core.finding_lifecycle_models import (
    FindingContextState,
    FindingLifecycleEvent,
)
from core.models import (
    Artifact,
    Finding,
    JobAttempt,
    Observation,
    Occurrence,
    ScannerJob,
    ScanRun,
    SourceSnapshot,
)
from django.utils import timezone

from tests.integration.test_execution import job as job
from tests.unit.test_semgrep import report, result

pytestmark = pytest.mark.django_db


@pytest.fixture
def baseline(job):
    run, leased, user, viewer = job
    origin = {
        "kind": "gitlab",
        "instance_url": "https://gitlab.example",
        "remote_project_id": 1,
        "repository_path": "team/service",
        "ref": "main",
        "commit_sha": "a" * 40,
        "tree_sha": "b" * 40,
        "web_url": "https://gitlab.example/team/service",
    }
    run.snapshot.origin = origin
    run.snapshot.save(update_fields=["origin"])
    execution.store_report(leased["attempt_id"], report([result()]))
    execution.finalize(leased["attempt_id"], {"exit_code": 0, "outcome": "completed"})
    run.refresh_from_db()
    lifecycle.reconcile_run(run)
    return run, Finding.objects.get(), user


def clone(
    baseline,
    present=False,
    ref=None,
    status="completed",
    coverage="complete",
    profile=None,
    scanner_profile=None,
    scanner="semgrep",
):
    run, finding, user = baseline
    source = copy.deepcopy(run.snapshot.origin)
    source["commit_sha"] = uuid.uuid4().hex + "a" * 8
    if ref:
        source["ref"] = ref
    snapshot = SourceSnapshot.objects.create(
        project=run.project,
        origin=source,
        archive_sha256=run.snapshot.archive_sha256,
        object_key=run.snapshot.object_key,
        manifest=run.snapshot.manifest,
        uploaded_by=user,
    )
    newer = ScanRun.objects.create(
        project=run.project,
        snapshot=snapshot,
        created_by=user,
        idempotency_key=uuid.uuid4().hex,
        request_sha256="a" * 64,
        profile=profile if profile is not None else run.profile,
        status=status,
        coverage=coverage,
        started_at=timezone.now() - timedelta(seconds=1),
        finished_at=timezone.now(),
    )
    source_job = run.jobs.get(scanner=scanner)
    job = ScannerJob.objects.create(
        run=newer,
        scanner=scanner,
        required=True,
        profile=scanner_profile if scanner_profile is not None else source_job.profile,
        status="succeeded" if status == "completed" else "failed",
        coverage=coverage,
    )
    if present:
        source_occurrence = Occurrence.objects.filter(finding=finding).first()
        original = source_occurrence.observation
        attempt = JobAttempt.objects.create(
            job=job,
            runner_id="fixture",
            fencing_token=1,
            lease_expires_at=timezone.now(),
            hard_deadline=timezone.now(),
            status="succeeded",
            finished_at=timezone.now(),
        )
        artifact = Artifact.objects.create(
            attempt=attempt,
            object_key=original.artifact.object_key,
            sha256=original.artifact.sha256,
            size=original.artifact.size,
        )
        observation = Observation.objects.create(
            attempt=attempt,
            artifact=artifact,
            result_index=0,
            provenance={**original.provenance, "run_id": str(newer.id)},
            location=original.location,
            original_severity=original.original_severity,
            severity=original.severity,
        )
        Occurrence.objects.create(finding=finding, observation=observation, snapshot=snapshot)
    return newer


def test_full_comparable_absence_resolves_and_reappearance_reopens_without_losing_evidence(
    baseline,
):
    run, finding, user = baseline
    original = Occurrence.objects.count()
    clean = clone(baseline)
    result = lifecycle.reconcile_run(clean)
    assert result.changes == 1 and result.code == "compared"
    finding.refresh_from_db()
    assert finding.status == "resolved"
    assert FindingContextState.objects.get().fixed_in_run_id == clean.id
    assert (
        lifecycle.reconcile_run(clean).id == result.id
        and FindingLifecycleEvent.objects.count() == 1
    )
    reappeared = clone(baseline, present=True)
    lifecycle.reconcile_run(reappeared)
    finding.refresh_from_db()
    assert finding.status == "reopened"
    state = FindingContextState.objects.get()
    assert state.status == "reopened" and state.last_seen_run_id == reappeared.id
    assert Occurrence.objects.count() == original + 1 and FindingLifecycleEvent.objects.count() == 2


@pytest.mark.parametrize(
    "case", ["partial", "failed", "diff", "changed_rules", "other_branch", "zip"]
)
def test_incomparable_or_incomplete_scans_never_close(baseline, case):
    run, finding, user = baseline
    args = {}
    if case == "partial":
        args.update(status="partial", coverage="partial")
    elif case == "failed":
        args.update(status="failed", coverage="error")
    elif case == "diff":
        args["profile"] = {**run.profile, "diff_only": True}
    elif case == "changed_rules":
        args["scanner_profile"] = {**run.jobs.get().profile, "rules_sha256": "f" * 64}
    elif case == "other_branch":
        args["ref"] = "feature/other"
    newer = clone(baseline, **args)
    if case == "zip":
        newer.snapshot.origin = {}
        newer.snapshot.save(update_fields=["origin"])
    lifecycle.reconcile_run(newer)
    finding.refresh_from_db()
    assert finding.status == "open"
    assert not FindingLifecycleEvent.objects.filter(status="resolved").exists()


def test_branch_states_independent_global_status_only_when_all_known_contexts_resolved(baseline):
    run, finding, user = baseline
    feature = clone(baseline, present=True, ref="feature/a")
    lifecycle.reconcile_run(feature)
    main_clean = clone(baseline)
    lifecycle.reconcile_run(main_clean)
    finding.refresh_from_db()
    assert finding.status == "open"
    assert FindingContextState.objects.get(source_scope__ref="main").status == "resolved"
    assert FindingContextState.objects.get(source_scope__ref="feature/a").status == "open"
    feature_clean = clone(baseline, ref="feature/a")
    lifecycle.reconcile_run(feature_clean)
    finding.refresh_from_db()
    assert finding.status == "resolved"


def test_late_older_run_does_not_reopen_newer_clean_state(baseline):
    run, finding, user = baseline
    old = clone(baseline, present=True)
    clean = clone(baseline)
    lifecycle.reconcile_run(clean)
    finding.refresh_from_db()
    assert finding.status == "resolved"
    lifecycle.reconcile_run(old)
    finding.refresh_from_db()
    assert finding.status == "resolved"
    assert FindingContextState.objects.get().last_checked_run_id == clean.id


def test_unknown_other_lineage_and_ambiguity_do_not_prove_global_fix(baseline):
    run, finding, user = baseline
    other = clone(baseline, present=True)
    other.snapshot.origin = {}
    other.snapshot.save(update_fields=["origin"])
    clean = clone(baseline)
    lifecycle.reconcile_run(clean)
    finding.refresh_from_db()
    assert finding.status == "open"
    assert FindingContextState.objects.get().status == "resolved"


def test_tag_artifact_does_not_share_branch_remediation_lineage(baseline, monkeypatch):
    from types import SimpleNamespace

    run, finding, user = baseline
    newer = clone(baseline)
    monkeypatch.setattr(
        lifecycle.CICheck.objects,
        "filter",
        lambda **kwargs: SimpleNamespace(
            first=lambda: SimpleNamespace(context={"source": "push", "ref_type": "tag"})
        ),
    )
    outcome = lifecycle.reconcile_run(newer)
    assert outcome.status == "skipped" and outcome.code == "unknown_lineage"
    finding.refresh_from_db()
    assert finding.status == "open"


def test_secret_absence_without_captured_fingerprint_key_is_not_fix_proof(baseline):
    run, finding, user = baseline
    job = run.jobs.get()
    job.scanner = "gitleaks"
    job.save(update_fields=["scanner"])
    clean = clone(baseline, scanner="gitleaks")
    lifecycle.reconcile_run(clean)
    finding.refresh_from_db()
    assert finding.status == "open"
    assert not FindingLifecycleEvent.objects.filter(status="resolved").exists()
