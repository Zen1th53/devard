from datetime import timedelta

import pytest
from core.models import Membership, Organization, Project
from core.runner_models import RunnerEnrollment, RunnerIdentity
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture
def enrollment():
    user = get_user_model().objects.create_user(username="maintainer")
    org = Organization.objects.create(name="org")
    project = Project.objects.create(organization=org, name="project")
    Membership.objects.create(user=user, project=project, role="maintainer")
    client = APIClient()
    client.force_authenticate(user)
    url = f"/api/v1/projects/{project.id}/runner-enrollments"
    issued = client.post(url, {"name": "test-runner", "scanners": ["semgrep"]}, format="json")
    assert issued.status_code == 201, issued.data
    return client, url, user, project, issued.data


def exchange(token, payload=None):
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION="Bearer " + token)
    return client.post("/api/v1/runner-enrollment/exchange", payload or {}, format="json")


def test_one_use_scope_and_no_plaintext(enrollment):
    client, url, user, project, issued = enrollment
    assert RunnerIdentity.objects.count() == 0
    assert issued["token"] not in client.get(url).content.decode()
    response = exchange(issued["token"])
    assert response.status_code == 201, response.data
    assert response["Cache-Control"] == "no-store"
    runner = RunnerIdentity.objects.get()
    assert runner.project_id == project.id and runner.scanners == ["semgrep"]
    assert runner.token_sha256 != response.data["token"]
    assert RunnerEnrollment.objects.get().consumed_at
    assert exchange(issued["token"]).status_code in (401, 403)
    assert RunnerIdentity.objects.count() == 1


@pytest.mark.parametrize("condition", ["expired", "revoked", "authority_removed"])
def test_invalid_grants_cannot_enroll(enrollment, condition):
    client, url, user, project, issued = enrollment
    if condition == "expired":
        RunnerEnrollment.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
    elif condition == "revoked":
        assert (
            client.post(url + "/" + str(issued["id"]) + "/revoke", {}, format="json").status_code
            == 200
        )
    else:
        Membership.objects.filter(user=user, project=project).delete()
    assert exchange(issued["token"]).status_code in (401, 403)
    assert RunnerIdentity.objects.count() == 0


def test_worker_cannot_widen_scope(enrollment):
    *_, issued = enrollment
    assert exchange(issued["token"], {"scanners": ["gitleaks"]}).status_code == 400
    assert exchange(issued["token"]).status_code == 201


def test_viewer_and_other_project_cannot_issue_or_revoke(enrollment):
    client, url, user, project, issued = enrollment
    viewer = get_user_model().objects.create_user(username="viewer")
    Membership.objects.create(user=viewer, project=project, role="viewer")
    client.force_authenticate(viewer)
    assert client.get(url).status_code == 403
    assert (
        client.post(url, {"name": "bad", "scanners": ["semgrep"]}, format="json").status_code == 403
    )
    assert (
        client.post(url + "/" + str(issued["id"]) + "/revoke", {}, format="json").status_code == 403
    )


def test_developer_registration_requires_project_manager_admission(enrollment):
    manager, url, owner, project, _ = enrollment
    developer = get_user_model().objects.create_user(username="developer")
    Membership.objects.create(user=developer, project=project, role="developer")
    client = APIClient()
    client.force_authenticate(developer)
    issued = client.post(url, {"name": "developer-machine", "scanners": ["semgrep"]}, format="json")
    assert issued.status_code == 201, issued.data
    result = exchange(issued.data["token"])
    assert result.status_code == 201
    runner = result.data["runner"]
    assert runner["admission"] == "pending" and not runner["usable"]
    worker = APIClient()
    worker.credentials(HTTP_AUTHORIZATION="Bearer " + result.data["token"])
    assert worker.post("/api/v1/internal/runner/connection", {}, format="json").data == {
        "admission": "pending",
        "ready": False,
    }
    assert worker.post(
        "/api/v1/internal/runner/lease",
        {"runner_id": "machine", "scanners": ["semgrep"]},
        format="json",
    ).status_code in (401, 403)
    decision = f"/api/v1/projects/{project.id}/runners/{runner['id']}/admission"
    body = {"action": "approve", "reason": "Machine ownership and software verified"}
    assert client.post(decision, body, format="json").status_code == 403
    assert manager.post(decision, body, format="json").status_code == 200
    assert worker.post("/api/v1/internal/runner/connection", {}, format="json").data["ready"]
    assert manager.post(decision, body, format="json").status_code == 400
    Membership.objects.filter(user=owner, project=project).delete()
    assert not worker.post("/api/v1/internal/runner/connection", {}, format="json").data["ready"]


def test_rejection_blocks_worker_and_token_revocation_is_owned(enrollment):
    manager, url, owner, project, grant = enrollment
    developer = get_user_model().objects.create_user(username="developer")
    Membership.objects.create(user=developer, project=project, role="developer")
    client = APIClient()
    client.force_authenticate(developer)
    assert (
        client.post(url + "/" + str(grant["id"]) + "/revoke", {}, format="json").status_code == 403
    )
    own = client.post(url, {"name": "machine", "scanners": ["semgrep"]}, format="json").data
    assert client.post(url + "/" + str(own["id"]) + "/revoke", {}, format="json").status_code == 200
    assert exchange(own["token"]).status_code in (401, 403)
    result = exchange(grant["token"])
    decision = f"/api/v1/projects/{project.id}/runners/{result.data['runner']['id']}/admission"
    assert (
        manager.post(
            decision, {"action": "reject", "reason": "Untrusted host"}, format="json"
        ).status_code
        == 200
    )
    worker = APIClient()
    worker.credentials(HTTP_AUTHORIZATION="Bearer " + result.data["token"])
    assert worker.post("/api/v1/internal/runner/connection", {}, format="json").data == {
        "admission": "rejected",
        "ready": False,
    }
