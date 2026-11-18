import copy
import json
from datetime import timedelta
from pathlib import Path

import pytest
from core import execution
from core.gates import BASELINE, digest, evaluate, metadata, verdict
from core.models import AuditEvent, Finding, GateEvaluation, PolicyVersion, ScannerJob
from django.contrib.auth import get_user_model
from django.utils import timezone
from jsonschema import Draft202012Validator, FormatChecker
from rest_framework.test import APIClient

from tests.integration.test_execution import job as job
from tests.unit.test_semgrep import report, result

pytestmark = pytest.mark.django_db


def client(user):
    c = APIClient()
    c.force_authenticate(user)
    return c


@pytest.fixture
def complete(job):
    run, leased, user, viewer = job
    execution.store_report(leased["attempt_id"], report([result()]))
    execution.finalize(leased["attempt_id"], {"exit_code": 0, "outcome": "completed"})
    # Seed other job states to isolate gate logic. Real four-scanner checks live in E2E.
    for scanner in ["gitleaks", "syft", "grype"]:
        ScannerJob.objects.create(
            run=run,
            scanner=scanner,
            status="succeeded",
            coverage="complete",
            profile={"database_built_at": timezone.now().isoformat()} if scanner == "grype" else {},
        )
    run.refresh_from_db()
    return run, user, viewer


def test_gate_uses_run_observations_and_stores_replayable_inputs(complete):
    run, user, viewer = complete
    response = client(user).post("/api/v1/gates/evaluate", {"run_id": str(run.id)}, format="json")
    assert response.status_code == 201
    assert response.data["status"] == "fail"
    saved = GateEvaluation.objects.get()
    assert saved.input_sha256 == digest(saved.inputs)
    assert verdict(saved.inputs, saved.policy.document)[:2] == (saved.status, saved.reasons)
    assert saved.policy.sha256 == digest(BASELINE)
    assert saved.reasons[0]["finding_id"] == str(Finding.objects.get().id)
    assert AuditEvent.objects.filter(action="gate.evaluated", resource_id=saved.id).count() == 1
    contract = json.loads(Path("packages/contracts/openapi.json").read_text())
    Draft202012Validator(
        {"$ref": "#/components/schemas/GateEvaluation", "components": contract["components"]},
        format_checker=FormatChecker(),
    ).validate(json.loads(response.content))
    detail = client(viewer).get(f"/api/v1/gates/{saved.id}")
    assert detail.status_code == 200
    assert b"eval(value)" not in detail.content and b"object_key" not in detail.content
    # Mutating the shared finding must not rewrite the severity of a historical observation.
    Finding.objects.update(severity="low", status="resolved", disposition="false_positive")
    again = evaluate(user, run.id)
    assert again.status == "fail"
    assert again.inputs["observations"][0]["triage_status"] == "resolved"
    assert GateEvaluation.objects.count() == 2
    saved.refresh_from_db()
    assert saved.inputs["observations"][0]["triage_status"] == "open"


def test_gate_reads_scoped_and_writes_denied_to_viewer(complete):
    run, user, viewer = complete
    endpoint = f"/api/v1/scan-runs/{run.id}/gate"
    assert client(viewer).get(endpoint).data == {"latest": None, "can_evaluate": False}
    assert (
        client(viewer)
        .post("/api/v1/gates/evaluate", {"run_id": str(run.id)}, format="json")
        .status_code
        == 403
    )
    stranger = get_user_model().objects.create_user(username="outsider", is_superuser=True)
    assert client(stranger).get(endpoint).status_code == 404
    assert (
        client(stranger)
        .post("/api/v1/gates/evaluate", {"run_id": str(run.id)}, format="json")
        .status_code
        == 404
    )
    g = evaluate(user, run.id)
    assert client(stranger).get(f"/api/v1/gates/{g.id}").status_code == 404
    assert (
        client(user)
        .post(
            "/api/v1/gates/evaluate",
            {"run_id": str(run.id), "policy": {"required_scanners": []}},
            format="json",
        )
        .status_code
        == 400
    )
    assert (
        client(user)
        .post("/api/v1/gates/evaluate", {"run_id": "not-a-uuid"}, format="json")
        .status_code
        == 400
    )


@pytest.mark.parametrize(
    "status,coverage", [("failed", "error"), ("skipped", "unsupported"), ("succeeded", "partial")]
)
def test_incomplete_required_job_never_passes(complete, status, coverage):
    run, user, _ = complete
    run.jobs.filter(scanner="grype").update(status=status, coverage=coverage)
    g = evaluate(user, run.id)
    assert g.status == "error"
    assert any(r["code"] == "incomplete_scanner" for r in g.reasons)
    assert any(r["code"] == "blocking_severity" for r in g.reasons)


def test_missing_scanner_optional_flag_and_unknown_severity(complete):
    run, user, _ = complete
    run.jobs.filter(scanner="gitleaks").delete()
    run.jobs.filter(scanner="semgrep").update(required=False)
    g = evaluate(user, run.id)
    assert g.status == "error" and g.reasons[0]["code"] == "missing_scanner"
    assert any(r["code"] == "blocking_severity" for r in g.reasons)
    run.jobs.filter(scanner="semgrep").first().attempts.first().observation_set.update(
        severity="unknown"
    )
    assert any(r["code"] == "unknown_severity" for r in evaluate(user, run.id).reasons)


def test_expiry_cannot_be_refreshed_and_policy_cannot_be_weakened(complete, monkeypatch):
    run, user, viewer = complete
    g = evaluate(user, run.id)
    later = g.expires_at + timedelta(seconds=1)
    monkeypatch.setattr("core.gates.timezone.now", lambda: later)
    assert metadata(g)["status"] == "expired" and metadata(g)["evaluated_status"] == "fail"
    assert evaluate(user, run.id).status == "expired"
    assert client(viewer).get(f"/api/v1/gates/{g.id}").data["status"] == "expired"
    PolicyVersion.objects.filter(id=g.policy_id).update(
        document={**BASELINE, "required_scanners": []}
    )
    response = client(user).post("/api/v1/gates/evaluate", {"run_id": str(run.id)}, format="json")
    assert response.status_code == 400


def test_pass_pending_database_expiry_and_secrets_are_separate(complete):
    run, user, _ = complete
    seed = evaluate(user, run.id).inputs
    clean = copy.deepcopy(seed)
    clean["observations"] = []
    assert verdict(clean, BASELINE)[0] == "pass"
    # Low severity secret is still blocking; manual triage has no exemption semantics.
    secret = {
        **seed["observations"][0],
        "scanner": "gitleaks",
        "severity": "low",
        "triage_disposition": "false_positive",
    }
    clean["observations"] = [secret]
    assert verdict(clean, BASELINE)[0] == "fail"
    clean["run_status"] = "running"
    assert verdict(clean, BASELINE)[0] == "pending"
    clean["run_status"] = "cancelled"
    assert verdict(clean, BASELINE)[0] == "error"
    clean["run_status"] = "completed"
    clean["observations"] = []
    grype = next(j for j in clean["jobs"] if j["scanner"] == "grype")
    grype["database_built_at"] = (timezone.now() - timedelta(days=4)).isoformat()
    assert verdict(clean, BASELINE)[0] == "expired"
    grype["database_built_at"] = None
    assert verdict(clean, BASELINE)[0] == "error"


def test_gate_requires_csrf_for_session_writes(complete, settings):
    run, user, _ = complete
    settings.AUTH_MODE = "local"
    c = APIClient(enforce_csrf_checks=True)
    c.force_login(user)
    assert c.get(f"/api/v1/scan-runs/{run.id}/gate").status_code == 200
    assert (
        c.post("/api/v1/gates/evaluate", {"run_id": str(run.id)}, format="json").status_code == 403
    )
    assert not GateEvaluation.objects.exists()


def test_gate_transaction_rolls_back_when_audit_cannot_be_saved(complete, monkeypatch):
    run, user, _ = complete

    def unavailable(**kwargs):
        raise RuntimeError("audit storage unavailable")

    monkeypatch.setattr(AuditEvent.objects, "create", unavailable)
    with pytest.raises(RuntimeError, match="audit storage unavailable"):
        evaluate(user, run.id)
    assert not GateEvaluation.objects.exists()
    assert not PolicyVersion.objects.exists()
