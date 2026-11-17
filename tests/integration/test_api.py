"""PostgreSQL integration tests; no implicit SQLite substitution."""

import io
import zipfile

import pytest
from core.models import Membership, Organization, OutboxEvent, Project, ScanRun, SourceSnapshot
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

pytestmark = pytest.mark.django_db


@pytest.fixture
def context(settings, tmp_path):
    settings.ORCHESTRATION = "legacy"
    settings.STORAGE_BACKEND = "local"
    settings.ARTIFACT_ROOT = tmp_path
    # These cases exercise an unconfigured scanner, independent of the live dev environment.
    settings.SCANNER_PROFILE = ""
    settings.AUTH_MODE = "local"
    user = get_user_model().objects.create_user(username="developer", password="demo-test-password")
    viewer = get_user_model().objects.create_user(username="viewer", password="demo-test-password")
    org = Organization.objects.create(name="Demo")
    project = Project.objects.create(organization=org, name="A")
    other = Project.objects.create(organization=org, name="B")
    Membership.objects.create(user=user, project=project, role="developer")
    Membership.objects.create(user=viewer, project=project, role="viewer")
    return user, viewer, project, other


def upload(client, project):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("demo.py", "print(1)")
    data.seek(0)
    data.name = "source.zip"
    return client.post(
        f"/api/v1/projects/{project.id}/snapshots", {"archive": data}, format="multipart"
    )


def test_upload_run_idempotency_and_scope(context):
    user, viewer, project, other = context
    client = APIClient()
    client.force_authenticate(user)
    response = upload(client, project)
    assert response.status_code == 201
    snapshot = response.data["id"]
    endpoint = f"/api/v1/projects/{project.id}/scan-runs"
    first = client.post(
        endpoint, {"snapshot_id": str(snapshot)}, format="json", HTTP_IDEMPOTENCY_KEY="one"
    )
    assert first.status_code == 201
    replay = client.post(
        endpoint, {"snapshot_id": str(snapshot)}, format="json", HTTP_IDEMPOTENCY_KEY="one"
    )
    assert replay.status_code == 200
    assert replay.data["id"] == first.data["id"]
    assert ScanRun.objects.count() == OutboxEvent.objects.count() == 1
    assert first.data["status"] == "pending"
    assert upload(client, other).status_code == 404
    client.force_authenticate(viewer)
    assert upload(client, project).status_code == 403
    assert (
        client.post(
            endpoint, {"snapshot_id": str(snapshot)}, format="json", HTTP_IDEMPOTENCY_KEY="two"
        ).status_code
        == 403
    )
    detail = client.get(f"/api/v1/scan-runs/{first.data['id']}")
    assert detail.status_code == 200
    assert "manifest" not in detail.data and "object_key" not in detail.data


def test_cross_project_snapshot_and_conflicting_key(context):
    user, _, project, other = context
    client = APIClient()
    client.force_authenticate(user)
    foreign = SourceSnapshot.objects.create(
        project=other,
        uploaded_by=user,
        archive_sha256="a" * 64,
        object_key="foreign.zip",
        manifest=[],
    )
    endpoint = f"/api/v1/projects/{project.id}/scan-runs"
    assert (
        client.post(
            endpoint,
            {"snapshot_id": str(foreign.id)},
            format="json",
            HTTP_IDEMPOTENCY_KEY="foreign",
        ).status_code
        == 404
    )
    first = upload(client, project).data["id"]
    second = upload(client, project).data["id"]
    assert (
        client.post(
            endpoint, {"snapshot_id": str(first)}, format="json", HTTP_IDEMPOTENCY_KEY="one"
        ).status_code
        == 201
    )
    assert (
        client.post(
            endpoint, {"snapshot_id": str(second)}, format="json", HTTP_IDEMPOTENCY_KEY="one"
        ).status_code
        == 409
    )


def test_login_requires_csrf(context):
    client = APIClient(enforce_csrf_checks=True)
    payload = {"username": "developer", "password": "demo-test-password"}
    assert client.post("/api/v1/session/login", payload).status_code == 403
    token = client.get("/api/v1/session").data["csrf_token"]
    assert client.post("/api/v1/session/login", payload, HTTP_X_CSRFTOKEN=token).status_code == 200
    assert client.post("/api/v1/session/logout").status_code == 403


def test_zip_expansion_error_is_actionable(context):
    import json
    from pathlib import Path

    from jsonschema import Draft202012Validator

    user, _, project, _ = context
    client = APIClient()
    client.force_authenticate(user)
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("test/large.pdf", b"x" * 200000)
    data.seek(0)
    data.name = "source.zip"
    response = client.post(
        f"/api/v1/projects/{project.id}/snapshots", {"archive": data}, format="multipart"
    )
    assert response.status_code == 400
    body = json.loads(response.content)
    schema = json.loads(Path("packages/contracts/openapi.json").read_text())["components"][
        "schemas"
    ]["ArchiveValidationError"]
    Draft202012Validator(schema).validate(body)
    assert body["code"] == "archive_ratio_limit"
    assert body["path"] == "test/large.pdf"
    assert not SourceSnapshot.objects.exists()
