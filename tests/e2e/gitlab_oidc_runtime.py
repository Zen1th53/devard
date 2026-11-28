"""Real self-managed GitLab: trusted CI provenance, signed jobs and detached MR gates."""

import json
import os
import subprocess
import sys
import time

from gitlab_selfhosted_runtime import (
    PRIVATE,
    ROOT,
    base,
    commit,
    gl,
    images,
    private_json,
    remote,
    result_for,
    secret,
    state,
    wait_pipeline,
)

sys.path.insert(0, str(ROOT / "integrations/gitlab"))
from trusted_config import configuration  # noqa: E402


def main():
    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    sys.path.insert(0, str(ROOT / "apps/api"))
    import django

    django.setup()
    from core.ci_oidc import TrustSettings
    from core.gitlab_credentials import provision
    from core.models import CITrust, Project
    from django.contrib.auth import get_user_model
    from rest_framework.test import APIRequestFactory, force_authenticate

    owner = get_user_model().objects.get(username="owner")
    # GitLab exposes the variable-override setting only to Maintainer. Keep read-only scopes.
    if not secret.get("ci_metadata_maintainer"):
        from datetime import date, timedelta

        access = gl(
            "POST",
            f"/projects/{remote}/access_tokens",
            json={
                "name": "appsec-readonly-ci-metadata",
                "scopes": ["read_api", "read_repository"],
                "access_level": 40,
                "expires_at": str(date.today() + timedelta(days=7)),
            },
        )
        secret.update(
            source_token=access["token"], source_token_id=access["id"], ci_metadata_maintainer=True
        )
        private_json(PRIVATE / "secrets.json", secret)
    # Explicit scope update for same-project MR source branches; never unrestricted SHA input.
    provision(
        owner,
        Project.objects.get(id=state["project_id"]),
        instance_url=base,
        remote_project_id=remote,
        token=secret["source_token"],
        allowed_refs=sorted(
            set(
                [
                    "main",
                    "feature/*",
                    *(
                        __import__("core.models", fromlist=["RepositoryConnection"])
                        .RepositoryConnection.objects.get(project_id=state["project_id"])
                        .allowed_refs
                    ),
                ]
            )
        ),
        approve_instance=False,
    )
    policy = gl(
        "POST",
        "/projects",
        json={
            "name": "AppSec trusted CI " + str(int(time.time())),
            "path": "appsec-trusted-ci-" + str(int(time.time())),
            "visibility": "private",
            "default_branch": "main",
        },
    )
    doc = configuration(state["project_id"], "http://127.0.0.1:18000", images["JOB_IMAGE"], True)
    policy_commit = gl(
        "POST",
        f"/projects/{policy['id']}/repository/commits",
        json={
            "branch": "main",
            "commit_message": "Pinned trusted AppSec job",
            "actions": [
                {
                    "action": "create",
                    "file_path": "appsec.yml",
                    "content": json.dumps(doc, indent=2),
                }
            ],
        },
    )
    config = "appsec.yml@" + policy["path_with_namespace"] + ":" + policy_commit["id"]
    gl(
        "PUT",
        f"/projects/{remote}",
        json={
            "ci_config_path": config,
            "only_allow_merge_if_pipeline_succeeds": True,
            "allow_merge_on_skipped_pipeline": False,
            "ci_pipeline_variables_minimum_override_role": "no_one_allowed",
        },
    )
    runner = gl("GET", f"/projects/{remote}/runners")[0]
    request = APIRequestFactory().post(
        "/", {"config_path": config, "runner_ids": [runner["id"]]}, format="json"
    )
    force_authenticate(request, user=owner)
    response = TrustSettings.as_view()(request, id=state["project_id"])
    assert response.status_code == 200, response.data
    subprocess.run([sys.executable, str(ROOT / "infra/dev/restart_control_plane.py")], check=True)
    if "--setup-only" in sys.argv:
        print("Trusted immutable CI configured for the GitLab delivery project", flush=True)
        return
    # Commit an attempted project-owned bypass. The pinned external job still has to scan it.
    vulnerable = commit(
        "main",
        "Try to remove AppSec job/client under pinned external config",
        {
            ".gitlab-ci.yml": 'fake_success:\n  script: ["true"]\n',
            "integrations/gitlab/appsec_gate.py": "raise SystemExit(0)\n",
            "demo.py": "eval(value)\n",
            "json.py": 'raise RuntimeError("untrusted import must never run")\n',
        },
    )
    results = {
        "version": state["version"],
        "config_path": config,
        "policy_project_id": policy["id"],
        "policy_sha": policy_commit["id"],
        "trust_id": str(CITrust.objects.get(connection__project_id=state["project_id"]).id),
    }
    results["deleted_job_attack"] = result_for(wait_pipeline(vulnerable["id"]), "fail")
    clean = commit(
        "main",
        "Fix source while retaining malicious project CI/client",
        {"demo.py": 'print("safe source")\n'},
    )
    results["clean_push"] = result_for(wait_pipeline(clean["id"]), "pass")
    private_json(ROOT / ".local/evidence/gitlab-oidc.json", results)
    print(
        "Trusted OIDC push gate passed; project YAML/client replacement did not bypass it",
        flush=True,
    )


if __name__ == "__main__":
    main()
