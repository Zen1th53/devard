import pytest
from rest_framework.test import APIClient

from tests.integration.test_execution import job as job

pytestmark = pytest.mark.django_db


def test_registry_requires_immutable_approved_reference_and_scoped_access(job):
    run, _, user, viewer = job
    api = APIClient()
    api.force_authenticate(user)
    url = f"/api/v1/projects/{run.project_id}/registry-imports"

    def send(reference):
        return api.post(
            url, {"reference": reference}, format="json", HTTP_IDEMPOTENCY_KEY="image-test"
        )

    assert send("docker.io/library/alpine:latest").status_code == 400
    assert send("attacker.invalid/image@sha256:" + "a" * 64).status_code == 400
    reference = "docker.io/library/alpine@sha256:" + "a" * 64
    first = send(reference)
    assert first.status_code == 201, first.data
    assert send(reference).data["id"] == first.data["id"]
    assert send("docker.io/library/alpine@sha256:" + "b" * 64).status_code == 409
    api.force_authenticate(viewer)
    assert send(reference).status_code == 403
