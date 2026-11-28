import json

import pytest
from core import execution
from core.finding_history import attribution
from core.models import RepositoryConnection
from django.utils import timezone
from rest_framework.test import APIClient

from tests.integration.test_execution import job as job
from tests.integration.test_finding_enrichment import prepare

pytestmark = pytest.mark.django_db


def test_history_requires_source_permission_and_matches_exact_snapshot(job, monkeypatch):
    run, finding, user, viewer = prepare(job)
    snapshot = run.snapshot
    url = "https://gitlab.example/team/app"
    snapshot.origin = {
        "kind": "gitlab",
        "web_url": url,
        "remote_project_id": 1,
        "commit_sha": "a" * 40,
        "ref": "main",
    }
    snapshot.save(update_fields=["origin"])
    RepositoryConnection.objects.create(
        project=run.project,
        secret_ref="fixture",
        instance_id="fixture",
        remote_project_id=1,
        repository_path="team/app",
        web_url=url,
        default_branch="main",
        allowed_refs=["main"],
        verified_at=timezone.now(),
    )
    raw = (
        execution.sources_for(snapshot, lambda name: name == "demo.py")["demo.py"]
        .decode()
        .splitlines()[0]
    )
    calls = []
    monkeypatch.setattr(
        "core.finding_history.gitlab.binding",
        lambda *args: {"project_id": 1, "allowed_refs": ["main"]},
    )

    def blame(binding, path):
        calls.append(path)
        return [
            {
                "commit": {
                    "id": "b" * 40,
                    "authored_date": "2026-11-21T00:00:00Z",
                    "author_email": "private@example.test",
                },
                "lines": [raw],
            }
        ]

    monkeypatch.setattr("core.finding_history.gitlab.get", blame)
    client = APIClient()
    client.force_authenticate(viewer)
    endpoint = f"/api/v1/findings/{finding.id}/line-history"
    query = {"snapshot_id": str(snapshot.id), "path": "demo.py", "line": 1}
    assert client.get(endpoint, query).status_code == 403
    assert not calls
    client.force_authenticate(user)
    response = client.get(endpoint, query)
    assert response.status_code == 200, response.data
    assert response.data["commits"][0]["sha"] == "b" * 40
    assert response.data["introduction_confirmed"] is False
    assert "ref=" + ("a" * 40) in calls[0] and "range%5Bstart%5D=1" in calls[0]
    assert "lines" not in response.data and "private@example.test" not in json.dumps(response.data)
    monkeypatch.setattr(
        "core.finding_history.gitlab.get",
        lambda *args: [{"commit": {"id": "b" * 40}, "lines": ["different content"]}],
    )
    assert attribution(snapshot, "demo.py", 1)["reason"] == "blame_does_not_match_snapshot"
    snapshot.origin["web_url"] = "https://elsewhere.invalid/team/app"
    assert attribution(snapshot, "demo.py", 1)["reason"] == "repository_binding_changed"
