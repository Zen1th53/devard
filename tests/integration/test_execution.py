import hashlib
import io
import json
import zipfile
from datetime import timedelta

import pytest
from core import execution
from core.models import (
    Evidence,
    Finding,
    JobAttempt,
    Membership,
    Observation,
    Organization,
    Project,
)
from core.services import Conflict, create_run, upload_snapshot
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from tests.unit.test_semgrep import report, result

pytestmark = pytest.mark.django_db


@pytest.fixture
def job(settings, tmp_path):
    settings.ORCHESTRATION = "legacy"
    settings.STORAGE_BACKEND = "local"
    settings.ARTIFACT_ROOT = tmp_path / "artifacts"
    settings.RUNNER_TOKEN = "test-runner-token"
    rules = __import__("pathlib").Path("scanners/adapters/semgrep/rules.yaml").read_bytes()
    profile = {
        "image": "test/semgrep@sha256:" + "a" * 64,
        "scanner_version": "1.99.0",
        "platform": "linux/arm64",
        "rules_sha256": hashlib.sha256(rules).hexdigest(),
        "license_reviewed": True,
    }
    path = tmp_path / "profile.json"
    path.write_text(json.dumps(profile))
    settings.SCANNER_PROFILE = str(path)
    user = get_user_model().objects.create_user(username="developer")
    viewer = get_user_model().objects.create_user(username="viewer")
    org = Organization.objects.create(name="demo")
    project = Project.objects.create(organization=org, name="A")
    Membership.objects.create(user=user, project=project, role="developer")
    Membership.objects.create(user=viewer, project=project, role="viewer")
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("demo.py", "eval(value)")
    from django.core.files.uploadedfile import SimpleUploadedFile

    snapshot = upload_snapshot(user, project.id, SimpleUploadedFile("source.zip", data.getvalue()))
    run, _ = create_run(user, project.id, snapshot.id, "test")
    leased = execution.lease("runner-a")
    assert leased["run_id"] == str(run.id)
    return run, leased, user, viewer


def test_finalize_idempotent_and_viewer_cannot_read_code(job):
    run, leased, user, viewer = job
    attempt_id = leased["attempt_id"]
    artifact = execution.store_report(attempt_id, report([result()]))
    payload = {"exit_code": 0, "outcome": "completed"}
    assert execution.finalize(attempt_id, payload)["status"] == "completed"
    assert execution.finalize(attempt_id, payload)["status"] == "completed"
    assert Finding.objects.count() == Observation.objects.count() == Evidence.objects.count() == 1
    finding = Finding.objects.get()
    client = APIClient()
    client.force_authenticate(viewer)
    response = client.get(f"/api/v1/findings/{finding.id}")
    assert response.status_code == 200
    assert b"eval(value)" not in response.content
    assert "snippet" not in response.data["occurrences"][0]
    assert client.get(f"/api/v1/artifacts/{artifact.id}/download").status_code == 403
    assert client.get(f"/api/v1/artifacts/{run.snapshot_id}/download").status_code == 403
    client.force_authenticate(user)
    assert (
        client.get(f"/api/v1/findings/{finding.id}").data["occurrences"][0]["snippet"]
        == "eval(value)"
    )
    with pytest.raises(Conflict):
        execution.finalize(attempt_id, {"exit_code": 2, "outcome": "failed"})


def test_lease_expiry_late_finalize_and_no_retry(job):
    run, leased, *_ = job
    attempt_id = leased["attempt_id"]
    JobAttempt.objects.filter(id=attempt_id).update(
        lease_expires_at=timezone.now() - timedelta(seconds=1)
    )
    with pytest.raises(Conflict):
        execution.finalize(attempt_id, {"exit_code": 0, "outcome": "completed"})
    execution.reap_expired()
    run.refresh_from_db()
    assert run.status == "timed_out"
    assert execution.lease("another") is None
    assert Finding.objects.count() == 0


def test_cancel_revokes_callbacks(job):
    run, leased, user, _ = job
    execution.cancel(user, run.id)
    with pytest.raises(Conflict):
        execution.heartbeat(leased["attempt_id"])
    with pytest.raises(Conflict):
        execution.store_report(leased["attempt_id"], report())


def test_parser_failure_does_not_become_clean(job):
    run, leased, *_ = job
    execution.store_report(leased["attempt_id"], b"{}")
    assert (
        execution.finalize(leased["attempt_id"], {"exit_code": 0, "outcome": "completed"})["status"]
        == "failed"
    )
    run.refresh_from_db()
    assert run.coverage == "error"
    assert Finding.objects.count() == 0


def test_wrong_capability_and_runner_token(job):
    _, leased, *_ = job
    client = APIClient()
    assert client.post("/api/v1/internal/runner/lease", {"runner_id": "x"}).status_code in (
        401,
        403,
    )
    endpoint = f"/api/v1/internal/runner/attempts/{leased['attempt_id']}/heartbeat"
    assert client.post(endpoint, {}, HTTP_AUTHORIZATION="Bearer test-runner-token").status_code in (
        401,
        403,
    )
    assert (
        client.post(endpoint, {}, HTTP_AUTHORIZATION="Bearer " + leased["capability"]).status_code
        == 200
    )


def test_finding_identity_survives_line_shift(job):
    run, leased, user, _ = job
    execution.store_report(leased["attempt_id"], report([result()]))
    execution.finalize(leased["attempt_id"], {"exit_code": 0, "outcome": "completed"})
    from django.core.files.uploadedfile import SimpleUploadedFile

    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("demo.py", "# new line\neval(value)")
    snapshot = upload_snapshot(user, run.project_id, SimpleUploadedFile("new.zip", data.getvalue()))
    next_run, _ = create_run(user, run.project_id, snapshot.id, "next-run")
    next_job = execution.lease("runner-a")
    item = result()
    item["start"]["line"] = item["end"]["line"] = 2
    execution.store_report(next_job["attempt_id"], report([item]))
    execution.finalize(next_job["attempt_id"], {"exit_code": 0, "outcome": "completed"})
    assert Finding.objects.count() == 1
    assert Observation.objects.count() == 2
    client = APIClient()
    client.force_authenticate(user)
    response = client.get(f"/api/v1/projects/{run.project_id}/findings?run_id={next_run.id}")
    assert len(response.data["results"]) == 1


def test_idle_lease_is_explicit_no_content(job):
    client = APIClient()
    response = client.post(
        "/api/v1/internal/runner/lease",
        {"runner_id": "idle"},
        format="json",
        HTTP_AUTHORIZATION="Bearer test-runner-token",
    )
    assert response.status_code == 204
    assert response.content == b""


def test_jobs_response_matches_ui_contract_and_hides_capability(job):
    from pathlib import Path

    from jsonschema import Draft202012Validator, FormatChecker

    run, _, _, viewer = job
    client = APIClient()
    client.force_authenticate(viewer)
    response = client.get(f"/api/v1/scan-runs/{run.id}/jobs")
    assert response.status_code == 200
    contract = json.loads(Path("packages/contracts/openapi.json").read_text())
    schema = {"$ref": "#/components/schemas/JobList", "components": contract["components"]}
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(
        json.loads(response.content)
    )
    assert b"capability" not in response.content
    assert b"runner_id" not in response.content
