"""Create private local GitLab acceptance credentials/project; never print secrets."""

import json
import os
import secrets
import subprocess
import sys
import time

import requests
from install import DOCKER, PRIVATE, ROOT, private_json

URL = "http://127.0.0.1:8929"


def main():
    private = PRIVATE / "secrets.json"
    if private.exists():
        raise SystemExit(
            "Bootstrap already exists; reuse the saved stand, do not overwrite credentials"
        )
    password = secrets.token_urlsafe(24)
    ruby = """require 'json'
u=User.find_by_username!('root')
u.password=PASSWORD
u.password_confirmation=PASSWORD
u.save!
t=u.personal_access_tokens.create!(name:'appsec-local-acceptance',scopes:['api'],expires_at:7.days.from_now)
puts JSON.generate({token:t.token})
""".replace("PASSWORD", json.dumps(password))
    result = subprocess.run(
        [*DOCKER, "exec", "-i", "appsec-gitlab", "gitlab-rails", "runner", "-"],
        input=ruby,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=180,
    )
    if result.returncode:
        raise SystemExit("GitLab Rails bootstrap failed; no credentials printed")
    token = json.loads(result.stdout.strip().splitlines()[-1])["token"]
    secret = {"root_password": password, "admin_token": token}
    private_json(private, secret)
    session = requests.Session()
    session.trust_env = False
    session.headers["PRIVATE-TOKEN"] = token

    def api(method, path, **kwargs):
        r = session.request(method, URL + "/api/v4" + path, timeout=30, **kwargs)
        if not r.ok:
            raise RuntimeError("GitLab " + path + " HTTP " + str(r.status_code))
        return r.json()

    version = api("GET", "/version")
    remote = api(
        "POST",
        "/projects",
        json={
            "name": "AppSec real GitLab acceptance",
            "path": "appsec-acceptance-" + str(int(time.time())),
            "visibility": "private",
            "initialize_with_readme": False,
            "default_branch": "main",
            "only_allow_merge_if_pipeline_succeeds": True,
            "allow_merge_on_skipped_pipeline": False,
        },
    )
    access = api(
        "POST",
        f"/projects/{remote['id']}/access_tokens",
        json={
            "name": "appsec-source-read-only",
            "scopes": ["read_api", "read_repository"],
            "access_level": 30,
            "expires_at": str(
                __import__("datetime").date.today() + __import__("datetime").timedelta(days=7)
            ),
        },
    )
    secret["source_token"] = access["token"]
    secret["source_token_id"] = access["id"]
    private_json(private, secret)
    package = {"name": "appsec-real-gitlab-acceptance", "version": "1.0.0"}
    initial = api(
        "POST",
        f"/projects/{remote['id']}/repository/commits",
        json={
            "branch": "main",
            "commit_message": "Initialize acceptance source",
            "actions": [
                {"action": "create", "file_path": "demo.py", "content": "eval(value)\n"},
                {"action": "create", "file_path": "package.json", "content": json.dumps(package)},
                {
                    "action": "create",
                    "file_path": "package-lock.json",
                    "content": json.dumps(
                        {**package, "lockfileVersion": 3, "packages": {"": package}}
                    ),
                },
            ],
        },
    )
    # Local development opt-in only; production HTTPS requirement stays unchanged.
    config = ROOT / ".local/dev-env.json"
    dev = json.loads(config.read_text())
    dev["APPSEC_GITLAB_LOCAL_HTTP"] = "1"
    private_json(config, dev)
    os.environ.update(dev)
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    sys.path.insert(0, str(ROOT / "apps/api"))
    import django

    django.setup()
    from core.models import OrganizationMembership
    from core.project_services import create_project
    from django.contrib.auth import get_user_model

    owner = get_user_model().objects.get(username="owner")
    org = OrganizationMembership.objects.get(user=owner, role="owner").organization
    project = create_project(
        owner,
        org.id,
        "GitLab Self-Managed acceptance",
        technology_stack="Python / Node.js",
        team_name="Local acceptance",
    )
    state = {
        "instance_url": URL,
        "version": version["version"],
        "revision": version["revision"],
        "edition": "CE",
        "remote_project_id": remote["id"],
        "repository_path": remote["path_with_namespace"],
        "project_id": str(project.id),
        "initial_sha": initial["id"],
        "real_gitlab_server": True,
    }
    private_json(PRIVATE / "state.json", state)
    subprocess.run([sys.executable, str(ROOT / "infra/dev/restart_control_plane.py")], check=True)
    print(
        "GitLab CE "
        + version["version"]
        + " bootstrapped; private credentials saved; AppSec project "
        + str(project.id),
        flush=True,
    )


if __name__ == "__main__":
    main()
