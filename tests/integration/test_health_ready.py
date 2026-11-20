from unittest.mock import patch

import pytest

pytestmark = pytest.mark.django_db


def test_readiness_detects_unavailable_dependencies_but_liveness_survives(
    client, settings, tmp_path
):
    settings.STORAGE_BACKEND = "local"
    settings.ARTIFACT_ROOT = tmp_path / "new-folder"
    settings.ORCHESTRATION = "legacy"
    assert client.get("/health/ready").status_code == 200
    with patch("core.health.check_artifact_store", side_effect=OSError("private endpoint")):
        response = client.get("/health/ready")
        assert response.status_code == 503 and response.json() == {"status": "unavailable"}
        assert client.get("/health/live").status_code == 200
    settings.ORCHESTRATION = "temporal"
    with patch("core.health.socket.create_connection", side_effect=ConnectionRefusedError):
        assert client.get("/health/ready").status_code == 503
