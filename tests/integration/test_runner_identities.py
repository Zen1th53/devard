"""Worker credentials are project scoped and revoke every existing capability."""

import pytest
from config.urls import urlpatterns as base_urls
from core import runner_identities
from core.models import Artifact, AuditEvent, Membership, Organization, Project
from core.runner_models import RunnerAttemptBinding, RunnerIdentity
from django.contrib.auth import get_user_model
from django.urls import path
from rest_framework.test import APIClient

from tests.integration.test_execution import job as job

urlpatterns = [
    *base_urls,
    path("api/v1/projects/<uuid:id>/runners", runner_identities.Runners.as_view()),
    path(
        "api/v1/projects/<uuid:id>/runners/<uuid:runner_id>/rotate",
        runner_identities.Rotate.as_view(),
    ),
    path(
        "api/v1/projects/<uuid:id>/runners/<uuid:runner_id>/revoke",
        runner_identities.Revoke.as_view(),
    ),
]
pytestmark = pytest.mark.django_db(transaction=True)


def human(user, csrf=False):
    c = APIClient(enforce_csrf_checks=csrf)
    c.force_login(user) if csrf else c.force_authenticate(user)
    return c


def worker(token):
    c = APIClient()
    c.credentials(HTTP_AUTHORIZATION="Bearer " + token)
    return c


@pytest.fixture
def enrolled(job, settings):
    settings.ROOT_URLCONF = __name__
    run, legacy, user, viewer = job
    Membership.objects.create(project=run.project, user=user, role="maintainer")
    run.jobs.update(max_attempts=2)
    endpoint = f"/api/v1/projects/{run.project_id}/runners"
    c = human(user)
    response = c.post(endpoint, {"name": "worker-a", "scanners": ["semgrep"]}, format="json")
    assert response.status_code == 201, response.data
    identity = RunnerIdentity.objects.get()
    raw = response.data["token"]
    assert identity.token_sha256 != raw and response["Cache-Control"] == "no-store"
    return run, legacy, user, viewer, c, endpoint, identity, raw


def lease(token, **changes):
    return worker(token).post(
        "/api/v1/internal/runner/lease",
        {"runner_id": "client-claimed-name", "scanners": ["semgrep"], **changes},
        format="json",
    )


def test_enrollment_scope_permissions_csrf_and_private_metadata(enrolled):
    run, legacy, user, viewer, c, endpoint, identity, raw = enrolled
    assert (
        human(viewer)
        .post(endpoint, {"name": "no", "scanners": ["semgrep"]}, format="json")
        .status_code
        == 403
    )
    assert (
        human(user, True)
        .post(endpoint, {"name": "csrf", "scanners": ["semgrep"]}, format="json")
        .status_code
        == 403
    )
    stranger = get_user_model().objects.create_user(username="unrelated", is_staff=True)
    assert human(stranger).get(endpoint).status_code == 404
    public = human(viewer).get(endpoint)
    assert public.status_code == 200 and public.data["can_manage"] is False
    assert (
        raw not in public.content.decode() and identity.token_sha256 not in public.content.decode()
    )
    assert "token" not in public.data["results"][0]
    assert (
        c.post(endpoint, {"name": "bad", "scanners": ["unknown-scanner"]}, format="json").status_code == 400
    )
    assert lease(raw, project_id="other").status_code == 400
    assert lease(raw, scanners=["gitleaks"]).status_code == 400
    response = lease(raw)
    assert response.status_code == 200 and response.data["run_id"] == str(run.id)
    binding = RunnerAttemptBinding.objects.get()
    assert binding.runner_id == identity.id and binding.credential_revision == 1
    assert binding.attempt.runner_id == "registered:" + str(identity.id)
    # Cosmetic runner_id cannot impersonate or widen the server-side identity.
    assert binding.attempt.runner_id != "client-claimed-name"
    assert lease("test-runner-token").status_code == 204


def test_rotation_revokes_plaintext_and_inflight_capabilities(enrolled):
    run, legacy, user, viewer, c, endpoint, identity, raw = enrolled
    response = lease(raw)
    assert response.status_code == 200
    attempt_id = response.data["attempt_id"]
    cap = response.data["capability"]
    assert (
        worker(cap)
        .post(f"/api/v1/internal/runner/attempts/{attempt_id}/heartbeat", {}, format="json")
        .status_code
        == 200
    )
    rotated = c.post(endpoint + f"/{identity.id}/rotate", {}, format="json")
    assert rotated.status_code == 200 and rotated["Cache-Control"] == "no-store"
    assert rotated.data["runner"]["revision"] == 2
    assert lease(raw).status_code in {401, 403}
    assert worker(cap).post(
        f"/api/v1/internal/runner/attempts/{attempt_id}/heartbeat", {}, format="json"
    ).status_code in {401, 403}
    attempt = RunnerAttemptBinding.objects.get().attempt
    attempt.refresh_from_db()
    assert attempt.status == "failed" and attempt.diagnostic_code == "runner_credential_rotated"
    run.refresh_from_db()
    assert run.status == "failed"  # fixture budget exhausted, no stranded job
    assert lease(rotated.data["token"]).status_code == 204
    assert AuditEvent.objects.filter(action="runner.rotated", resource_id=identity.id).count() == 1


def test_revocation_denies_every_callback_and_never_restores_bootstrap(enrolled):
    run, legacy, user, viewer, c, endpoint, identity, raw = enrolled
    response = lease(raw)
    assert response.status_code == 200
    attempt_id = response.data["attempt_id"]
    cap = response.data["capability"]
    revoked = c.post(endpoint + f"/{identity.id}/revoke", {}, format="json")
    assert revoked.status_code == 200 and revoked.data["revoked_at"]
    assert c.post(endpoint + f"/{identity.id}/revoke", {}, format="json").status_code == 200
    for suffix, method in [
        ("heartbeat", "post"),
        ("input", "get"),
        ("rules", "get"),
        ("report", "put"),
        ("finalize", "post"),
        ("redaction-key", "post"),
    ]:
        url = f"/api/v1/internal/runner/attempts/{attempt_id}/{suffix}"
        client = worker(cap)
        response = (
            getattr(client, method)(url)
            if method == "get"
            else getattr(client, method)(url, b"{}", content_type="application/json")
        )
        assert response.status_code in {401, 403}, suffix
    assert not Artifact.objects.exists()
    assert lease(raw).status_code in {401, 403}
    assert lease("test-runner-token").status_code == 204
    assert c.post(endpoint + f"/{identity.id}/rotate", {}, format="json").status_code == 400
    assert AuditEvent.objects.filter(action="runner.revoked", resource_id=identity.id).count() == 1


def test_legacy_bootstrap_requires_explicit_flag_and_cannot_claim_enrolled_project(
    enrolled, settings
):
    run, legacy, user, viewer, c, endpoint, identity, raw = enrolled
    settings.RUNNER_ALLOW_LEGACY_BOOTSTRAP = False
    assert lease("test-runner-token").status_code in {401, 403}
    assert worker(legacy["capability"]).post(
        f"/api/v1/internal/runner/attempts/{legacy['attempt_id']}/heartbeat", {}, format="json"
    ).status_code in {401, 403}
    assert lease(raw).status_code == 200


def test_manager_revocation_and_cross_project_attempts_fail_closed(enrolled):
    run, legacy, user, viewer, c, endpoint, identity, raw = enrolled
    response = lease(raw)
    assert response.status_code == 200
    cap = response.data["capability"]
    attempt_id = response.data["attempt_id"]
    other_org = Organization.objects.create(name="other")
    other = Project.objects.create(organization=other_org, name="foreign")
    assert (
        c.post(
            f"/api/v1/projects/{other.id}/runners/{identity.id}/revoke", {}, format="json"
        ).status_code
        == 404
    )
    Membership.objects.filter(project=run.project, user=user, role="maintainer").delete()
    assert lease(raw).status_code in {401, 403}
    assert worker(cap).post(
        f"/api/v1/internal/runner/attempts/{attempt_id}/heartbeat", {}, format="json"
    ).status_code in {401, 403}


def test_enrollment_audit_failure_rolls_back_identity_and_legacy_fence(job, settings, monkeypatch):
    settings.ROOT_URLCONF = __name__
    run, legacy, user, viewer = job
    Membership.objects.create(project=run.project, user=user, role="maintainer")

    def unavailable(**kwargs):
        raise RuntimeError("audit unavailable")

    monkeypatch.setattr(AuditEvent.objects, "create", unavailable)
    with pytest.raises(RuntimeError, match="audit unavailable"):
        human(user).post(
            f"/api/v1/projects/{run.project_id}/runners",
            {"name": "rollback", "scanners": ["semgrep"]},
            format="json",
        )
    assert not RunnerIdentity.objects.exists()
    attempt = run.jobs.first().attempts.first()
    assert attempt.status == "leased"


def test_revocation_requeues_with_remaining_budget_and_denies_stale_finalize(enrolled):
    run, legacy, user, viewer, c, endpoint, identity, raw = enrolled
    # First enrollment consumed fixture's legacy attempt; allow another retry slot by
    # using a newly created queued job run, independently of scanner implementation.
    from core import execution
    from core.services import create_run

    execution.finalize(
        legacy["attempt_id"], {"outcome": "failed", "exit_code": None}
    ) if False else None
    next_run, _ = create_run(user, run.project_id, run.snapshot_id, "registered-retry")
    next_run.jobs.update(max_attempts=2)
    # Existing fixture run is older; finish its only available registered attempt first.
    old = lease(raw)
    assert old.status_code == 200
    worker(old.data["capability"]).post(
        f"/api/v1/internal/runner/attempts/{old.data['attempt_id']}/finalize",
        {"outcome": "failed", "exit_code": None},
        format="json",
    )
    first = lease(raw)
    assert first.status_code == 200 and first.data["run_id"] == str(next_run.id)
    rotated = c.post(endpoint + f"/{identity.id}/rotate", {}, format="json")
    assert rotated.status_code == 200
    next_run.refresh_from_db()
    assert next_run.status == "running"
    retry = lease(rotated.data["token"])
    assert retry.status_code == 200 and retry.data["attempt_number"] == 2
    assert worker(first.data["capability"]).post(
        f"/api/v1/internal/runner/attempts/{first.data['attempt_id']}/finalize",
        {"outcome": "completed", "exit_code": 0},
        format="json",
    ).status_code in {401, 403}


def test_revocation_serializes_against_an_already_admitted_callback(enrolled, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from core import execution
    from django.db import close_old_connections

    run, legacy, user, viewer, c, endpoint, identity, raw = enrolled
    response = lease(raw)
    assert response.status_code == 200
    cap = response.data["capability"]
    attempt_id = response.data["attempt_id"]
    admitted = Event()
    release = Event()
    revoking = Event()
    original = execution.heartbeat

    def gated(id):
        admitted.set()
        if not release.wait(timeout=5):
            raise RuntimeError("test callback barrier timeout")
        return original(id)

    monkeypatch.setattr(execution, "heartbeat", gated)

    def callback():
        close_old_connections()
        try:
            return (
                worker(cap)
                .post(f"/api/v1/internal/runner/attempts/{attempt_id}/heartbeat", {}, format="json")
                .status_code
            )
        finally:
            close_old_connections()

    def revoke():
        close_old_connections()
        revoking.set()
        try:
            return (
                human(user).post(endpoint + f"/{identity.id}/revoke", {}, format="json").status_code
            )
        finally:
            close_old_connections()

    with ThreadPoolExecutor(2) as pool:
        callback_result = pool.submit(callback)
        assert admitted.wait(timeout=2)
        revoke_result = pool.submit(revoke)
        assert revoking.wait(timeout=2)
        try:
            assert not revoke_result.done()
        finally:
            release.set()
        assert callback_result.result(timeout=5) == 200
        assert revoke_result.result(timeout=5) == 200
    assert worker(cap).post(
        f"/api/v1/internal/runner/attempts/{attempt_id}/heartbeat", {}, format="json"
    ).status_code in {401, 403}
