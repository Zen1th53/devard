import hashlib
import io
import json
import zipfile

import pytest
from core import execution
from core.models import Artifact, Evidence, Membership, Organization, Project
from core.secret_keys import project_key
from core.services import create_run, upload_snapshot
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from rest_framework.exceptions import ValidationError
from rest_framework.test import APIClient

from scanners.adapters.gitleaks.parser import RULES_PATH, redact

pytestmark = pytest.mark.django_db


@pytest.fixture
def gitleaks_job(settings, tmp_path, monkeypatch):
    settings.RUNNER_ALLOW_LEGACY_BOOTSTRAP = True  # Explicit isolated legacy-capability regression.
    settings.STORAGE_BACKEND = "local"
    settings.ARTIFACT_ROOT = tmp_path / "objects"
    settings.ORCHESTRATION = "legacy"
    settings.SECRETS_HMAC_KEY = "synthetic-project-key-for-tests-only" * 2
    profile = {
        "image": "test/gitleaks@sha256:" + "a" * 64,
        "platform": "linux/arm64",
        "license_reviewed": True,
        "scanner_version": "8.30.1",
        "rules_sha256": hashlib.sha256(RULES_PATH.read_bytes()).hexdigest(),
    }
    path = tmp_path / "gitleaks.json"
    path.write_text(json.dumps(profile))
    settings.GITLEAKS_PROFILE = str(path)
    monkeypatch.setattr("core.services.active_profile", lambda: {"id": "test-semgrep"})
    user = get_user_model().objects.create_user(username="developer")
    viewer = get_user_model().objects.create_user(username="viewer")
    org = Organization.objects.create(name="Org")
    project = Project.objects.create(organization=org, name="Secrets")
    Membership.objects.create(project=project, user=user, role="developer")
    Membership.objects.create(project=project, user=viewer, role="viewer")
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as z:
        z.writestr("config.env", "TOKEN=synthetic-credential-for-tests-only\n")
    snapshot = upload_snapshot(user, project.id, SimpleUploadedFile("input.zip", stream.getvalue()))
    run, _ = create_run(user, project.id, snapshot.id, "test-key")
    leased = execution.lease("secrets-runner", ["gitleaks"])
    return run, leased, user, viewer


def safe_report(run):
    key = project_key(run.project_id)
    raw = json.dumps(
        [
            {
                "RuleID": "github-pat",
                "File": "/input/config.env",
                "Secret": "synthetic-credential-for-tests-only",
                "Match": "plaintext",
                "StartLine": 1,
                "EndLine": 1,
            }
        ]
    ).encode()
    return redact(raw, {"config.env"}, key["key"], key["key_id"], "8.30.1")


def test_plaintext_report_rejected_before_storage(gitleaks_job, settings):
    run, leased, _, _ = gitleaks_job
    with pytest.raises(ValidationError) as exc:
        execution.store_report(leased["attempt_id"], b'[{"Secret":"plaintext"}]')
    assert getattr(exc.value, "status_code", None) == 400
    assert Artifact.objects.count() == 0
    assert not (settings.ARTIFACT_ROOT / "reports").exists()
    artifact = execution.store_report(leased["attempt_id"], safe_report(run))
    execution.finalize(leased["attempt_id"], {"exit_code": 10, "outcome": "completed"})
    assert Evidence.objects.get().snippet == "[REDACTED]"
    assert artifact.source_sensitive is True
    run.refresh_from_db()
    assert run.status == "running"  # Mandatory Semgrep remains unfinished.


def test_scoped_key_capability_no_browser_access_and_revocation(gitleaks_job):
    run, leased, user, _ = gitleaks_job
    client = APIClient()
    endpoint = f"/api/v1/internal/runner/attempts/{leased['attempt_id']}/redaction-key"
    client.force_authenticate(user)
    assert client.post(endpoint, {}, format="json").status_code in {401, 403}
    response = client.post(
        endpoint, {}, format="json", HTTP_AUTHORIZATION="Bearer " + leased["capability"]
    )
    assert response.status_code == 200
    assert response["Cache-Control"] == "no-store"
    assert response.data == project_key(run.project_id)
    assert project_key(run.project_id) != project_key("another-project")
    execution.cancel(user, run.id)
    assert (
        client.post(
            endpoint, {}, format="json", HTTP_AUTHORIZATION="Bearer " + leased["capability"]
        ).status_code
        == 409
    )


def test_gitleaks_viewer_has_no_evidence_or_raw_report(gitleaks_job):
    run, leased, user, viewer = gitleaks_job
    artifact = execution.store_report(leased["attempt_id"], safe_report(run))
    execution.finalize(leased["attempt_id"], {"exit_code": 10, "outcome": "completed"})
    observation = artifact.observation_set.get()
    finding = observation.occurrence.finding
    assert finding.fingerprint_version == "secret-hmac-v1"
    client = APIClient()
    client.force_authenticate(viewer)
    response = client.get(f"/api/v1/findings/{finding.id}")
    assert response.status_code == 200
    assert "snippet" not in response.data["occurrences"][0]
    assert client.get(f"/api/v1/artifacts/{artifact.id}/download").status_code == 403


def test_gitleaks_lease_matches_contract(gitleaks_job):
    from pathlib import Path

    from jsonschema import Draft202012Validator, FormatChecker

    _, leased, _, _ = gitleaks_job
    schema = json.loads(Path("packages/contracts/job.schema.json").read_text())
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(leased)


def test_gitleaks_tool_failure_is_not_a_finding_exit(gitleaks_job):
    run, leased, _, _ = gitleaks_job
    execution.store_report(leased["attempt_id"], safe_report(run))
    execution.finalize(leased["attempt_id"], {"exit_code": 1, "outcome": "completed"})
    job = run.jobs.get(scanner="gitleaks")
    assert job.status == "failed" and job.coverage == "error"
    assert Evidence.objects.count() == 0


def test_gitleaks_source_context_redacts_secret_and_keeps_neighboring_lines(
    gitleaks_job, monkeypatch
):
    from core import finding_source

    run, leased, user, viewer = gitleaks_job
    artifact = execution.store_report(leased["attempt_id"], safe_report(run))
    execution.finalize(leased["attempt_id"], {"exit_code": 10, "outcome": "completed"})
    finding = artifact.observation_set.get().occurrence.finding
    monkeypatch.setattr(
        finding_source,
        "sources_for",
        lambda *args: {
            "config.env": b"TOKEN=synthetic-credential-for-tests-only\nPORT=8080\nMODE=test"
        },
    )
    client = APIClient()
    client.force_authenticate(user)
    response = client.get(f"/api/v1/findings/{finding.id}")
    assert response.status_code == 200
    source = response.data["occurrences"][0]["source_context"]
    assert source["lines"] == ["[REDACTED]", "PORT=8080", "MODE=test"]
    assert b"synthetic-credential-for-tests-only" not in response.content
    client.force_authenticate(viewer)
    assert (
        "source_context" not in client.get(f"/api/v1/findings/{finding.id}").data["occurrences"][0]
    )
