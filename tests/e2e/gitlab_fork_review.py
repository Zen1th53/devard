"""Run explicitly via pytest against the local private CE stand using an isolated test DB."""

import datetime
import sys
import time
from pathlib import Path
from urllib.parse import quote

import pytest

from tests.integration.test_execution import job as job

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from gitlab_selfhosted_runtime import base, gl, private_json  # noqa: E402

GROUP = "appsec-mr-review-fixture"
NAME = "inert-review-source"


def fixture_project():
    groups = gl("GET", "/groups", params={"search": GROUP})
    group = next((g for g in groups if g["full_path"] == GROUP), None)
    if not group:
        group = gl("POST", "/groups", json={"name": GROUP, "path": GROUP, "visibility": "private"})
    projects = gl("GET", f"/groups/{group['id']}/projects", params={"search": NAME})
    project = next((p for p in projects if p["path_with_namespace"] == GROUP + "/" + NAME), None)
    if not project:
        project = gl(
            "POST",
            "/projects",
            json={
                "name": NAME,
                "namespace_id": group["id"],
                "visibility": "private",
                "initialize_with_readme": True,
                "default_branch": "main",
                "auto_devops_enabled": False,
                "builds_access_level": "disabled",
            },
        )
    assert project["visibility"] == "private" and project["builds_access_level"] == "disabled"
    base_path = f"/projects/{project['id']}"
    if not gl("GET", base_path + "/repository/branches/main")["protected"]:
        gl(
            "POST",
            base_path + "/protected_branches",
            json={"name": "main", "push_access_level": 0, "merge_access_level": 40},
        )
    assert gl("GET", base_path + "/repository/branches/main")["protected"]
    forks = gl("GET", base_path + "/forks")
    fork = next((f for f in forks if f["path"] == "inert-review-fork"), None)
    if not fork:
        fork = gl(
            "POST",
            base_path + "/fork",
            expected=(201, 202),
            json={
                "path": "inert-review-fork",
                "name": "inert-review-fork",
                "visibility": "private",
            },
        )
    fork_path = f"/projects/{fork['id']}"
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        fork = gl("GET", fork_path)
        if fork.get("import_status") == "finished":
            break
        time.sleep(1)
    assert fork.get("import_status") == "finished"
    if fork.get("builds_access_level") != "disabled":
        gl("PUT", fork_path, json={"builds_access_level": "disabled", "auto_devops_enabled": False})
    mrs = gl("GET", base_path + "/merge_requests", params={"state": "opened"})
    mr = next(
        (m for m in mrs if m["source_project_id"] == fork["id"] and m["source_branch"] == "review"),
        None,
    )
    if mr is None:
        branches = gl("GET", fork_path + "/repository/branches")
        if not any(b["name"] == "review" for b in branches):
            gl("POST", fork_path + "/repository/branches", json={"branch": "review", "ref": "main"})
        files = gl("GET", fork_path + "/repository/tree", params={"ref": "review"})
        if not any(f["name"] == "review.txt" for f in files):
            gl(
                "POST",
                fork_path + "/repository/files/" + quote("review.txt", safe=""),
                json={
                    "branch": "review",
                    "commit_message": "Inert fork review fixture",
                    "content": "AppSec fork snapshot acceptance\n",
                },
            )
        mr = gl(
            "POST",
            fork_path + "/merge_requests",
            json={
                "source_branch": "review",
                "target_branch": "main",
                "target_project_id": project["id"],
                "title": "Inert fork source review",
            },
        )
    return project, fork, gl("GET", base_path + f"/merge_requests/{mr['iid']}")


@pytest.mark.django_db(transaction=True)
def test_real_private_fork_exact_ref_preliminary(job, settings, tmp_path):
    from core import gates
    from core.models import Membership, SourceImport
    from django.utils import timezone
    from rest_framework.test import APIClient

    from services.fetcher.__main__ import process_one

    assert base == "http://127.0.0.1:8929"
    project, fork, mr = fixture_project()
    scoped_path = f"/projects/{project['id']}/access_tokens"
    credential = gl(
        "POST",
        scoped_path,
        json={
            "name": "temporary-fork-review",
            "access_level": 20,
            "scopes": ["read_api", "read_repository"],
            "expires_at": str(datetime.date.today() + datetime.timedelta(days=1)),
        },
    )
    try:
        local_run, _, user, _ = job
        Membership.objects.create(project=local_run.project, user=user, role="maintainer")
        settings.GITLAB_LOCAL_HTTP = True
        path = tmp_path / "gitlab.json"
        settings.GITLAB_CONFIG_PATH = path
        private_json(
            path,
            {
                "instances": {"ce": {"url": base}},
                "credentials": {
                    "read-fork-ref": {
                        "platform_project_id": str(local_run.project_id),
                        "instance_id": "ce",
                        "project_id": project["id"],
                        "token": credential["token"],
                        "allowed_refs": ["main", "refs/merge-requests/*/head"],
                    }
                },
            },
        )
        client = APIClient()
        client.force_authenticate(user)
        prefix = f"/api/v1/projects/{local_run.project_id}"
        assert (
            client.post(
                prefix + "/repository", {"secret_ref": "read-fork-ref"}, format="json"
            ).status_code
            == 200
        )
        request = {"mr_iid": mr["iid"], "mr_ref": "head", "expected_sha": mr["sha"]}
        result = client.post(
            prefix + "/source-imports", request, format="json", HTTP_IDEMPOTENCY_KEY="fork-review"
        )
        assert result.status_code == 202, result.data
        assert process_one()
        row = SourceImport.objects.get(id=result.data["id"])
        assert row.status == "completed", row.diagnostic_code
        origin = row.run.snapshot.origin
        assert (
            origin["commit_sha"] == mr["sha"]
            and origin["merge_request"]["source_project_id"] == fork["id"]
        )
        assert any(f["path"] == "review.txt" for f in row.run.snapshot.manifest)
        gate = gates.verdict(gates.capture(row.run, timezone.now()), gates.GITLAB_POLICY)
        assert "preliminary_scope" in [r["code"] for r in gate[1]]
        private_json(
            ROOT / ".local/evidence/gitlab-fork-review.json",
            {
                "stand": "GitLab CE localhost",
                "target_project_id": project["id"],
                "source_project_id": fork["id"],
                "iid": mr["iid"],
                "commit": mr["sha"],
                "tree": origin["tree_sha"],
                "preliminary": True,
                "publication_enforced": False,
            },
        )
    finally:
        gl("DELETE", scoped_path + f"/{credential['id']}", expected=(204,))
