import json
from pathlib import Path
from unittest.mock import patch

import pytest
from core import gates, gitlab, gitlab_review
from core.models import SourceImport
from core.services import create_run
from django.utils import timezone
from jsonschema import Draft202012Validator

from services.fetcher.__main__ import process_one
from tests.gitlab_fixture import git
from tests.gitlab_fixture import gitlab_server as gitlab_server
from tests.integration.test_execution import job as job
from tests.integration.test_repositories import api
from tests.integration.test_repositories import source as source

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture
def review(source, monkeypatch):
    run, user, viewer, client, server, path = source
    config = json.loads(path.read_text())
    config["credentials"]["scoped"]["allowed_refs"].append("refs/merge-requests/*")
    path.write_text(json.dumps(config))
    ref = "refs/merge-requests/5/head"
    git(server.bare, "update-ref", ref, server.first)
    data = {
        "/merge_requests/5": {
            "iid": 5,
            "state": "opened",
            "target_project_id": 7,
            "source_project_id": 99,
            "source_branch": "fork-work",
            "target_branch": "main",
            "sha": server.first,
        },
    }
    original = gitlab.get

    def get(binding, path):
        assert binding["project_id"] == 7
        if path in data:
            return data[path]
        return original(binding, path)

    monkeypatch.setattr(gitlab, "get", get)
    payload = {"mr_iid": 5, "mr_ref": "head", "expected_sha": server.first}
    return source, data, payload


def post(source, payload, key="mr-review", client=None):
    return (client or source[3]).post(
        f"/api/v1/projects/{source[0].project_id}/source-imports",
        payload,
        format="json",
        HTTP_IDEMPOTENCY_KEY=key,
    )


def test_fork_ref_import_is_bound_to_target_and_all_later_runs_are_preliminary(review):
    source, _, payload = review
    accepted = post(source, payload)
    assert accepted.status_code == 202, accepted.data
    assert post(source, payload).data["id"] == accepted.data["id"]
    assert process_one()
    row = SourceImport.objects.get()
    assert row.status == "completed", row.diagnostic_code
    assert row.run.snapshot.origin["merge_request"]["source_project_id"] == 99
    assert row.run.snapshot.origin["commit_sha"] == payload["expected_sha"]
    assert row.run.snapshot.origin["remote_project_id"] == 7
    run, _ = create_run(source[1], row.project_id, row.run.snapshot_id, "another-run")
    contract = json.loads(Path("packages/contracts/openapi.json").read_text())
    Draft202012Validator(contract["components"]["schemas"]["SourceOrigin"]).validate(
        run.snapshot.origin
    )
    for scanned in [run, row.run]:
        assert scanned.profile["preliminary"] is True
        captured = gates.capture(scanned, timezone.now())
        assert "preliminary_scope" in [
            r["code"] for r in gates.verdict(captured, gates.GITLAB_POLICY)[1]
        ]


def test_changed_or_unapproved_mr_never_scans(review):
    source, data, payload = review
    assert post(source, payload, client=api(source[2])).status_code == 403
    assert post(source, {**payload, "expected_sha": "0" * 40}).status_code == 409
    assert post(source, {**payload, "ref": "main"}).status_code == 400
    assert post(source, payload).status_code == 202
    data["/merge_requests/5"]["state"] = "closed"
    assert process_one()
    row = SourceImport.objects.get()
    assert row.status == "failed" and row.run_id is None
    data["/merge_requests/5"]["state"] = "opened"
    config = json.loads(source[5].read_text())
    config["credentials"]["scoped"]["allowed_refs"] = ["main"]
    source[5].write_text(json.dumps(config))
    assert post(source, payload, key="narrow").status_code == 400


def test_ref_change_and_post_fetch_target_movement_discard_snapshot(review):
    source, _, payload = review
    assert post(source, payload).status_code == 202
    capture = gitlab_review.capture

    def moved(binding, iid, mode):
        item = capture(binding, iid, mode)
        if SourceImport.objects.filter(status="processing").exists():
            item["target_sha"] = "e" * 40
        return item

    with patch.object(gitlab_review, "capture", moved):
        assert process_one()
    row = SourceImport.objects.get()
    assert row.diagnostic_code == "mr_context_changed" and row.run_id is None


@pytest.mark.parametrize("mode", ["merge", "train"])
def test_synthetic_ref_fetches_exact_git_object_separately_from_source(review, mode):
    source, data, payload = review
    server = source[4]
    git(server.source, "commit", "--allow-empty", "-m", "Synthetic preview fixture")
    sha = git(server.source, "rev-parse", "HEAD")
    ref = f"refs/merge-requests/5/{mode}"
    git(server.source, "push", str(server.bare), "HEAD:" + ref)
    pipeline = {
        "id": 17,
        "sha": sha,
        "tag": False,
        "ref": ref,
        "source": "merge_request_event",
        "project_id": 7,
    }
    data["/merge_requests/5"]["head_pipeline"] = pipeline
    data["/pipelines/17"] = pipeline
    data["/merge_requests/5/pipelines?per_page=100"] = [pipeline]
    payload.update(mr_ref=mode, expected_sha=sha)
    assert post(source, payload).status_code == 202
    assert process_one()
    row = SourceImport.objects.get()
    assert row.run.snapshot.origin["commit_sha"] == sha != row.review_context["source_sha"]
    assert row.run.snapshot.origin["merge_request"]["pipeline_id"] == 17
    assert row.run.profile["preliminary"]
    data["/merge_requests/5/pipelines?per_page=100"] = []
    assert post(source, payload, key="unrelated").status_code == 400
