"""Enroll the dedicated local acceptance project's release bot."""

import datetime
import fcntl
import json
import os
import sys

from install import ROOT

sys.path.insert(0, str(ROOT / "tests/e2e"))
from gitlab_selfhosted_runtime import base, gl, remote, state  # noqa: E402

sys.path.insert(0, str(ROOT))
from infra.ops.common import write_private  # noqa: E402


def main():
    if base != "http://127.0.0.1:8929":
        raise SystemExit("Expected local GitLab CE")
    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    sys.path.insert(0, str(ROOT / "apps/api"))
    import django

    django.setup()
    from core.models import RepositoryConnection
    from core.release_publisher import load_binding, verify_publisher

    proof = json.loads((ROOT / ".local/evidence/gitlab-trivy.json").read_text())
    project_id = state["project_id"]
    connection = RepositoryConnection.objects.select_related("project").get(project_id=project_id)
    if (
        proof["project_id"] != project_id
        or connection.remote_project_id != remote
        or not connection.repository_path.startswith("root/appsec-acceptance-")
    ):
        raise SystemExit("Unexpected repository identity")
    tag = proof["release_decision"]["tag"]
    if not tag.startswith("v0.1-five-engine-"):
        raise SystemExit("Expected the protected acceptance tag")
    path = ROOT / ".local/gitlab-release.json"
    with (path.parent / "gitlab-release.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        config = json.loads(path.read_text()) if path.exists() else {"bindings": {}}
        if project_id in config["bindings"]:
            verify_publisher(*load_binding(connection.project), tag)
            print("Existing local publisher verified")
            return
        endpoint = f"/projects/{remote}/access_tokens"
        token = gl(
            "POST",
            endpoint,
            json={
                "name": "ASOC local release publisher",
                "access_level": 40,
                "scopes": ["api"],
                "expires_at": str(datetime.date.today() + datetime.timedelta(days=7)),
            },
        )
        try:
            config["bindings"][project_id] = {
                "instance_id": connection.instance_id,
                "project_id": remote,
                "bot_user_id": token["user_id"],
                "token": token["token"],
                "allowed_tags": ["v0.1-five-engine-*"],
            }
            write_private(path, config)
            verify_publisher(*load_binding(connection.project), tag)
        except BaseException:
            gl("DELETE", endpoint + "/" + str(token["id"]), expected=(204,))
            del config["bindings"][project_id]
            write_private(path, config)
            raise
    print("Project release publisher verified; credential expires " + token["expires_at"])


if __name__ == "__main__":
    main()
