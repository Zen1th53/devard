"""Real Developer cannot replace trusted CI/configuration/variables; no tokens in evidence."""

import json
import secrets
import time
from datetime import datetime, timedelta, timezone

import requests
from gitlab_selfhosted_runtime import ROOT, base, gl, private_json, remote


def main():
    path = ROOT / ".local/evidence/gitlab-oidc.json"
    e = json.loads(path.read_text())
    login = "gate-dev-" + str(int(time.time()))
    user = gl(
        "POST",
        "/users",
        json={
            "username": login,
            "name": "Acceptance Developer",
            "email": login + "@example.invalid",
            "password": secrets.token_urlsafe(24),
            "skip_confirmation": True,
        },
    )
    gl("POST", f"/projects/{remote}/members", json={"user_id": user["id"], "access_level": 30})
    token = gl(
        "POST",
        f"/users/{user['id']}/personal_access_tokens",
        json={
            "name": "temporary-acceptance",
            "scopes": ["api"],
            "expires_at": str(datetime.now(timezone.utc).date() + timedelta(days=1)),
        },
    )
    session = requests.Session()
    session.trust_env = False
    session.headers["PRIVATE-TOKEN"] = token["token"]
    try:
        who = session.get(base+"/api/v4/user",timeout=20)
        assert who.status_code==200 and who.json()["id"]==user["id"], "Developer identity must authenticate before authorization probes"
        checks = [
            (
                "project_settings",
                "PUT",
                f"/projects/{remote}",
                {"ci_config_path": ".gitlab-ci.yml"},
            ),
            (
                "policy_repository",
                "POST",
                f"/projects/{e['policy_project_id']}/repository/commits",
                {
                    "branch": "main",
                    "commit_message": "unauthorized override",
                    "actions": [
                        {"action": "update", "file_path": "appsec.yml", "content": "evil: true"}
                    ],
                },
            ),
            (
                "project_variables",
                "POST",
                f"/projects/{remote}/variables",
                {"key": "APPSEC_API_URL", "value": "https://foreign.invalid"},
            ),
            (
                "pipeline_variables",
                "POST",
                f"/projects/{remote}/pipeline",
                {"ref": "main", "variables": [{"key": "CI_COMMIT_SHA", "value": "a" * 40}]},
            ),
        ]
        results = {}
        for name, method, endpoint, body in checks:
            response = session.request(method, base + "/api/v4" + endpoint, json=body, timeout=20)
            assert response.status_code in {400, 403, 404}, (name, response.status_code)
            results[name] = response.status_code
        e["developer_boundaries"] = results
        private_json(path, e)
    finally:
        gl("DELETE", f"/personal_access_tokens/{token['id']}", expected=(204,))
    print(
        "Real Developer settings/policy/variables overrides rejected; temporary PAT revoked",
        flush=True,
    )


if __name__ == "__main__":
    main()
