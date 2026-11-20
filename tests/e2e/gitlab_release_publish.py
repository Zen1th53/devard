"""Publish the existing, five-scanner-proven local fixture tag through the ASOC broker."""

import datetime
import json
import os
import sys
import tempfile
from pathlib import Path
from urllib.parse import quote

from gitlab_selfhosted_runtime import ROOT, base, gl, private_json, remote


def main():
    assert base == "http://127.0.0.1:8929"
    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    sys.path.insert(0, str(ROOT / "apps/api"))
    import django

    django.setup()
    from core.models import RepositoryConnection
    from django.contrib.auth import get_user_model
    from rest_framework.test import APIClient

    proof = json.loads((ROOT / ".local/evidence/gitlab-trivy.json").read_text())
    project_id = proof["project_id"]
    prior = proof["release_decision"]
    connection = RepositoryConnection.objects.get(project_id=project_id)
    assert connection.remote_project_id == remote and prior["allowed"]
    assert prior["tag"].startswith("v0.1-five-engine-") and connection.repository_path.startswith(
        "root/appsec-acceptance-"
    )
    prefix = f"/api/v1/projects/{project_id}/release-publications"
    client = APIClient()
    client.force_authenticate(get_user_model().objects.get(username="owner"))
    candidate = {
        "tag": prior["tag"],
        "commit_sha": prior["sha"],
        "expected_gate_id": prior["gate_id"],
        "pipeline_id": prior["pipeline_id"],
    }
    key = "release-acceptance-" + prior["gate_id"]
    existing = client.get(prefix).data["results"]
    if any(r["tag"] == candidate["tag"] and r["status"] != "rejected" for r in existing):
        same = client.post(prefix, candidate, format="json", HTTP_IDEMPOTENCY_KEY=key)
        assert same.status_code == 200 and same.data["status"] == "published", same.data["code"]
        print("Verified existing idempotent published receipt", same.data["id"])
        return
    registry = f"/projects/{remote}/access_tokens"
    token = gl(
        "POST",
        registry,
        json={
            "name": "temporary-asoc-release-publisher",
            "access_level": 40,
            "scopes": ["api"],
            "expires_at": str(datetime.date.today() + datetime.timedelta(days=1)),
        },
    )
    try:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "publisher.json"
            os.environ["APPSEC_GITLAB_RELEASE_CONFIG"] = str(path)
            private_json(
                path,
                {
                    "bindings": {
                        project_id: {
                            "instance_id": connection.instance_id,
                            "project_id": remote,
                            "bot_user_id": token["user_id"],
                            "token": token["token"],
                            "allowed_tags": [prior["tag"]],
                        }
                    }
                },
            )
            # The rejected attempt precedes the actual publish. Verify the Releases API is empty for this tag.
            denied = client.post(
                prefix,
                {**candidate, "commit_sha": "0" * 40},
                format="json",
                HTTP_IDEMPOTENCY_KEY=key + "-deny-" + str(token["id"]),
            )
            assert denied.status_code == 409 and denied.data["code"] == "expected_sha_changed", (
                denied.data["code"]
            )
            path = f"/projects/{remote}/releases/" + quote(candidate["tag"], safe="")
            gl("GET", path, expected=(404,))
            result = client.post(prefix, candidate, format="json", HTTP_IDEMPOTENCY_KEY=key)
            assert result.status_code == 200 and result.data["status"] == "published", result.data[
                "code"
            ]
            actual = gl("GET", path)
            assert (
                actual["commit"]["id"] == candidate["commit_sha"]
                and actual["author"]["id"] == token["user_id"]
            )
            repeat = client.post(prefix, candidate, format="json", HTTP_IDEMPOTENCY_KEY=key)
            assert repeat.data["id"] == result.data["id"] and repeat.data["status"] == "published"
            private_json(
                ROOT / ".local/evidence/gitlab-release-publisher.json",
                {
                    "tag": prior["tag"],
                    "pipeline_id": prior["pipeline_id"],
                    "commit_sha": prior["sha"],
                    "publication_id": str(result.data["id"]),
                    "project_bot_id": token["user_id"],
                    "wrong_sha_denied": True,
                    "remote_release_verified": True,
                    "repeat_idempotent": True,
                    "direct_api_enforcement": False,
                },
            )
            print(
                "Published local protected fixture tag through current Gate and verified remote release, author and idempotency."
            )
    finally:
        gl("DELETE", registry + f"/{token['id']}", expected=(204,))


if __name__ == "__main__":
    main()
