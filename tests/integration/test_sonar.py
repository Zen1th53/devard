import json

import pytest
from core import sonar
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from tests.integration.test_execution import job as job

pytestmark = pytest.mark.django_db


@pytest.fixture
def setup(job, tmp_path, monkeypatch):
    run, _, _, viewer = job
    sha = "a" * 40
    source = {
        "kind": "gitlab",
        "commit_sha": sha,
        "instance_url": "https://gitlab.example",
        "remote_project_id": 47,
        "ref": "main",
    }
    run.snapshot.origin = source
    run.snapshot.save(update_fields=["origin"])
    cfg = tmp_path / "sonar.json"
    cfg.write_text(
        json.dumps(
            {
                "projects": {
                    str(run.project_id): {
                        "organization_id": str(run.project.organization_id),
                        "origin": "https://sonar.example",
                        "project_key": "demo",
                        "gitlab_instance_url": source["instance_url"],
                        "gitlab_project_id": 47,
                        "gitlab_ref": "main",
                        "token": "fixture-read-token",
                    }
                }
            }
        )
    )
    cfg.chmod(0o600)
    monkeypatch.setenv("APPSEC_SONAR_CONFIG", str(cfg))
    client = APIClient()
    client.force_authenticate(viewer)
    return run, client, f"/api/v1/scan-runs/{run.id}/sonar", sha, cfg


def test_exact_sha_uses_analysis_id_and_external_gate_only(setup, monkeypatch):
    run, client, url, sha, _ = setup
    calls = []

    def get(cfg, path, params, **kwargs):
        calls.append((path, params))
        if path.startswith("/api/project_analyses/"):
            return {
                "analyses": [
                    {"key": "latest", "revision": "b" * 40},
                    {"key": "exact", "revision": sha, "date": "2026-01-01T11:00:00+0000"},
                ]
            }
        return {"projectStatus": {"status": "ERROR"}}

    monkeypatch.setattr(sonar, "read_json", get)
    response = client.get(url + "?sha=" + "b" * 40 + "&project=foreign")
    assert response.status_code == 200 and response.json()["status"] == "ERROR"
    assert response.json()["analysis_id"] == "exact"
    assert calls == [
        ("/api/project_analyses/search", {"project": "demo", "ps": 100, "p": 1}),
        ("/api/qualitygates/project_status", {"analysisId": "exact"}),
    ]
    assert run.gate_evaluations.count() == 0


def test_scoped_access_binding_and_unknown_state(setup, monkeypatch):
    run, client, url, sha, cfg = setup
    calls = []

    def get(*args, **kwargs):
        calls.append(1)
        return {"analyses": [{"key": "other", "revision": "c" * 40}]}

    monkeypatch.setattr(sonar, "read_json", get)
    assert client.get(url).json() == {"state": "not_found", "commit_sha": sha}
    source = run.snapshot.origin
    for key, value in [
        ("ref", "fork"),
        ("kind", "zip"),
        ("instance_url", "https://foreign.example"),
        ("remote_project_id", 48),
    ]:
        run.snapshot.origin = {**source, key: value}
        run.snapshot.save(update_fields=["origin"])
        assert client.get(url).json() == {"state": "outside_binding"}
    assert calls == [1]
    client.force_authenticate(get_user_model().objects.create_user("outsider"))
    assert client.get(url).status_code == 404
    cfg.unlink()


def test_missing_insecure_binding_and_invalid_remote_status(setup, monkeypatch):
    run, client, url, sha, cfg = setup
    responses = iter(
        [
            {"analyses": [{"key": "a", "revision": sha, "date": "2026-01-01T11:00:00Z"}]},
            {"projectStatus": {"status": "INVALID"}},
        ]
    )
    monkeypatch.setattr(sonar, "read_json", lambda *a, **k: next(responses))
    assert client.get(url).status_code == 503
    cfg.chmod(0o644)
    assert client.get(url).status_code == 503
    cfg.unlink()
    assert client.get(url).json() == {"state": "unconfigured"}
