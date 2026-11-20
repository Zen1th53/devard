import json
from datetime import timedelta
from pathlib import Path

import pytest
from core.gates import GITLAB_CI_POLICY, verdict
from core.models import (
    AuditEvent,
    CICheck,
    CIToken,
    GateEvaluation,
    Membership,
    RepositoryConnection,
)
from django.utils import timezone
from jsonschema import Draft202012Validator, FormatChecker
from rest_framework.test import APIClient

from services.fetcher.__main__ import process_one
from tests.gitlab_fixture import git
from tests.gitlab_fixture import gitlab_server as gitlab_server
from tests.integration.test_execution import job as job
from tests.integration.test_repositories import source as source

pytestmark = pytest.mark.django_db(transaction=True)


def issue(source):
    run, _, _, c, _, _ = source
    response = c.post(
        f"/api/v1/projects/{run.project_id}/ci-tokens", {"name": "Fixture CI"}, format="json"
    )
    assert response.status_code == 201
    assert response["Cache-Control"] == "no-store"
    raw = response.data["token"]
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION="Bearer " + raw)
    return client, raw, response.data["metadata"]


def context(server, **changes):
    return {
        "instance_url": server.url,
        "remote_project_id": 7,
        "pipeline_id": 101,
        "ref": "main",
        "commit_sha": server.first,
        "source": "push",
        **changes,
    }


def test_ci_tokens_are_once_only_scoped_csrf_protected_and_revocable(source):
    run, user, viewer, c, server, _ = source
    endpoint = f"/api/v1/projects/{run.project_id}/ci-tokens"
    session = APIClient(enforce_csrf_checks=True)
    session.force_login(user)
    assert session.post(endpoint, {"name": "no csrf"}, format="json").status_code == 403
    session.force_authenticate(viewer)
    assert session.post(endpoint, {"name": "viewer"}, format="json").status_code == 403
    ci, raw, meta = issue(source)
    token = CIToken.objects.get()
    assert token.token_sha256 == digest_string(raw) and raw not in str(token.__dict__)
    assert raw not in str(c.get(endpoint).data)
    assert ci.get(f"/api/v1/projects/{run.project_id}").status_code == 403
    browser = APIClient()
    browser.force_login(user)
    assert browser.post("/api/v1/ci/checks", context(server), format="json").status_code == 401
    response = ci.post("/api/v1/ci/checks", context(server), format="json")
    assert response.status_code == 202
    assert c.post(endpoint + f"/{meta['id']}/revoke", {}, format="json").status_code == 200
    assert ci.get("/api/v1/ci/checks/" + str(response.data["id"])).status_code == 401
    process_one()
    assert CICheck.objects.get().source_import.diagnostic_code == "ci_identity_revoked"
    assert AuditEvent.objects.filter(action="ci.token_revoked").count() == 1


def digest_string(value):
    import hashlib

    return hashlib.sha256(value.encode()).hexdigest()


@pytest.mark.parametrize(
    "change",
    [
        {"remote_project_id": 8},
        {"instance_url": "https://foreign.invalid"},
        {"commit_sha": "a" * 40},
        {"ref": "release/v1"},
        {"pipeline_id": 102},
        {"source": "merge_request_event"},
        {"policy": {}},
    ],
)
def test_ci_rejects_cross_context_and_policy_override(source, change):
    ci, _, _ = issue(source)
    response = ci.post("/api/v1/ci/checks", context(source[4], **change), format="json")
    assert response.status_code in {400, 503}
    assert not CICheck.objects.exists()


@pytest.mark.parametrize(
    "change",
    [{"source": "merge_request_event"}, {"tag": True}, {"project_id": 8}, {"sha": "b" * 40}],
)
def test_server_pipeline_fields_cannot_be_spoofed(source, change):
    source[4].pipeline.update(change)
    ci, _, _ = issue(source)
    assert ci.post("/api/v1/ci/checks", context(source[4]), format="json").status_code == 400
    assert not CICheck.objects.exists()


def test_unprotected_branch_rejected(source):
    source[4].protected = False
    ci, _, _ = issue(source)
    assert ci.post("/api/v1/ci/checks", context(source[4]), format="json").status_code == 400


@pytest.mark.parametrize("revoke", ["expiry", "connection", "membership", "account"])
def test_identity_revocation_closes_access(source, revoke):
    run, user, _, _, server, _ = source
    ci, _, _ = issue(source)
    if revoke == "expiry":
        CIToken.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
    elif revoke == "connection":
        RepositoryConnection.objects.update(revision=2)
    elif revoke == "membership":
        Membership.objects.filter(user=user, project=run.project, role="maintainer").delete()
    else:
        user.is_active = False
        user.save(update_fields=["is_active"])
    assert ci.post("/api/v1/ci/checks", context(server), format="json").status_code == 401


def test_ci_fetches_pipeline_sha_after_head_moves_and_pins_policy(source, admission_scanner_profiles):
    _, _, _, _, server, _ = source
    ci, _, _ = issue(source)
    response = ci.post("/api/v1/ci/checks", context(server), format="json")
    assert response.status_code == 202
    id = str(response.data["id"])
    assert (
        ci.post("/api/v1/ci/checks", context(server), format="json").data["id"]
        == response.data["id"]
    )
    assert CICheck.objects.count() == 1
    (server.source / "demo.py").write_text('print("changed HEAD")\n')
    git(server.source, "add", ".")
    git(server.source, "commit", "-m", "second")
    git(server.source, "push", str(server.bare), "main")
    server.sha = git(server.source, "rev-parse", "HEAD")
    assert process_one()
    check = CICheck.objects.get()
    row = check.source_import
    assert row.status == "completed", row.diagnostic_code
    assert row.run.snapshot.origin["commit_sha"] == server.first != server.sha
    # Isolate protocol/gate behavior with seeded complete jobs; actual scanners are E2E-only.
    run = row.run
    run.jobs.update(status="succeeded", coverage="complete")
    from core.models import ScannerJob
    from core.profile import static_job_profile

    for scanner in ["gitleaks", "syft", "grype"]:
        ScannerJob.objects.get_or_create(
            run=run,
            scanner=scanner,
            defaults={
                "status": "succeeded",
                "coverage": "complete",
                "profile": static_job_profile(scanner),
            },
        )
    run.status = "completed"
    run.coverage = "complete"
    run.finished_at = timezone.now()
    run.save()
    result = ci.get("/api/v1/ci/checks/" + id)
    assert result.status_code == 200 and result.data["status"] == "pass"
    gate = GateEvaluation.objects.get()
    assert gate.policy.document == GITLAB_CI_POLICY
    assert gate.inputs["ci_context"] == context(server)
    assert verdict(gate.inputs, gate.policy.document)[0] == "pass"
    assert ci.get("/api/v1/ci/checks/" + id).data["gate_id"] == gate.id
    assert GateEvaluation.objects.count() == 1
    contract = json.loads(Path("packages/contracts/openapi.json").read_text())
    Draft202012Validator(
        {"$ref": "#/components/schemas/CICheck", "components": contract["components"]},
        format_checker=FormatChecker(),
    ).validate(json.loads(result.content))
    gate.expires_at = timezone.now() - timedelta(seconds=1)
    gate.save()
    assert ci.get("/api/v1/ci/checks/" + id).data["status"] == "expired"
    server.protected = False
    assert ci.get("/api/v1/ci/checks/" + id).status_code == 503


def test_other_ci_token_cannot_read_check(source):
    first, _, _ = issue(source)
    response = first.post("/api/v1/ci/checks", context(source[4]), format="json")
    second, _, _ = issue(source)
    assert second.get("/api/v1/ci/checks/" + str(response.data["id"])).status_code == 404


def test_token_issue_rolls_back_with_audit(source, monkeypatch):
    def fail(**kwargs):
        raise RuntimeError("audit unavailable")

    monkeypatch.setattr(AuditEvent.objects, "create", fail)
    with pytest.raises(RuntimeError, match="audit unavailable"):
        issue(source)
    assert not CIToken.objects.exists()

@pytest.mark.parametrize("visibility", ["private", "public", "internal", None, "invalid"])
def test_automatic_codeql_uses_verified_gitlab_visibility(source, settings, visibility):
    from core import ci as ci_api
    from core import codeql_ci

    _, _, _, _, server, _ = source
    settings.CODEQL_CI_PROJECTS = {"all-private"}
    if visibility is not None:
        server.visibility = visibility
    client, _, _ = issue(source)
    response = client.post("/api/v1/ci/checks", context(server), format="json")
    assert response.status_code == 202
    assert process_one()
    check = CICheck.objects.get()
    if visibility in (None, "invalid"):
        assert check.source_import.run_id is None
        result = client.get(f"/api/v1/ci/checks/{check.id}").data
        assert (result["status"], result["diagnostic_code"]) == ("error", "gitlab_visibility_unverified")
        return
    run = check.source_import.run
    assert run.snapshot.origin["visibility"] == visibility
    assert run.jobs.filter(scanner="codeql", required=True).exists() == (visibility == "private")
    if visibility != "private":
        assert {"scanner": "codeql", "status": "outside_private_scope"} in ci_api.pipeline_progress(run)["stages"]
        assert not codeql_ci.process_next(None, None)


def test_codeql_unsupported_languages_explained_in_pipeline_and_ci_receipt(source, settings):
    from core.ci import pipeline_progress
    from tests.gitlab_fixture import git

    _, _, _, _, server, _ = source
    settings.CODEQL_CI_PROJECTS = {"all-private"}
    server.visibility = "private"
    git(server.source, "rm", "demo.py")
    for name in ("Module.kt", "lib.rs", "View.swift"):
        (server.source / name).write_text("// source\n")
    git(server.source, "add", ".")
    git(server.source, "commit", "-m", "Build-dependent languages only")
    git(server.source, "push", str(server.bare), "HEAD:main")
    server.sha = git(server.source, "rev-parse", "HEAD")
    server.pipeline["sha"] = server.sha
    client, _, _ = issue(source)
    response = client.post("/api/v1/ci/checks", context(server, commit_sha=server.sha), format="json")
    assert response.status_code == 202
    assert process_one()
    check = CICheck.objects.get()
    run = check.source_import.run
    reason = "Профиль CodeQL неприменим к исходникам Kotlin, Rust, Swift"
    assert not run.jobs.filter(scanner="codeql").exists()
    assert {"scanner": "codeql", "status": "not_applicable", "reason": reason} in pipeline_progress(run)["stages"]
    receipt = client.get(f"/api/v1/ci/checks/{check.id}").data
    assert receipt["not_applicable_reasons"] == {"codeql": reason}
