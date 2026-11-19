"""Install merge enforcement on the dedicated local GitLab acceptance project only.

Administrator operation. Installs a project hook and a separate project merge bot.
Secrets stay in mode-0600 files, not command arguments, output or source credentials.
"""

import hashlib
import io
import json
import os
import secrets
import subprocess
import sys
import tarfile
import time
from datetime import datetime, timedelta, timezone

from install import DOCKER, PRIVATE, ROOT, private_json

sys.path.insert(0, str(ROOT / "tests/e2e"))
from gitlab_selfhosted_runtime import gl, remote, state  # noqa: E402


def docker(*args, input=None):
    return subprocess.run([*DOCKER, *args], input=input, check=True, capture_output=True).stdout


def wait_relay():
    probe = """import urllib.request, urllib.error, sys
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
r = urllib.request.Request('http://172.17.0.1:18001/api/v1/internal/gitlab/merge-permit', data=b'{}', headers={'Content-Type':'application/json'})
try:
    opener.open(r, timeout=2)
except urllib.error.HTTPError as e:
    sys.exit(0 if e.code == 403 else 1)
except Exception:
    sys.exit(1)
sys.exit(1)
"""
    for _ in range(20):
        result = subprocess.run(
            [*DOCKER, "exec", "appsec-gitlab", "/opt/gitlab/embedded/bin/python3", "-c", probe],
            capture_output=True,
        )
        if result.returncode == 0:
            return
        time.sleep(0.25)
    raise RuntimeError("Merge relay/admission API is not ready")


def main():
    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    sys.path.insert(0, str(ROOT / "apps/api"))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    import django

    django.setup()
    from core.models import AuditEvent, MergeBroker, Project, RepositoryConnection
    from django.contrib.auth import get_user_model
    from django.db import transaction

    connection = RepositoryConnection.objects.get(project_id=state["project_id"])
    assert connection.remote_project_id == remote
    hook = ROOT / "integrations/gitlab/merge_hook.py"
    # Rails reads the actual Gitaly storage path. Never interpolate a caller-supplied repository.
    rails = f'p = Project.find({int(remote)}); puts "APPSEC_PATH=" + p.repository.disk_path'
    output = docker("exec", "appsec-gitlab", "gitlab-rails", "runner", rails).decode()
    disk = next(
        line.split("=", 1)[1] for line in output.splitlines() if line.startswith("APPSEC_PATH=")
    )
    assert disk.startswith("@hashed/") and ".." not in disk
    repo = disk + ".git"
    hook_dir = "/var/opt/gitlab/git-data/repositories/" + repo + "/custom_hooks"
    # Refuse to silently replace an unrelated administrator's hooks.
    probe = (
        docker(
            "exec",
            "appsec-gitlab",
            "sh",
            "-c",
            'if [ -d "$1" ]; then find "$1" -type f -printf "%f\\n"; fi',
            "sh",
            hook_dir,
        )
        .decode()
        .splitlines()
    )
    if any(name not in {"pre-receive", "appsec.json"} for name in probe):
        raise SystemExit("Existing custom hooks need manual review")
    if probe:
        existing = docker("exec", "appsec-gitlab", "cat", hook_dir + "/pre-receive")
        if b"Managed GitLab pre-receive hook" not in existing:
            raise SystemExit("Refusing to replace an unmanaged hook")

    config_path = ROOT / ".local/gitlab.json"
    config = json.loads(config_path.read_text())
    reference = "merge-project-" + str(connection.project_id).replace("-", "")
    merge_path = ROOT / ".local/gitlab-merge.json"
    merge_config = (
        json.loads(merge_path.read_text()) if merge_path.exists() else {"merge_credentials": {}}
    )
    value = merge_config["merge_credentials"].get(reference)
    if not value:
        token = gl(
            "POST",
            f"/projects/{remote}/access_tokens",
            json={
                "name": "AppSec merge broker",
                "scopes": ["api"],
                "access_level": 40,
                "expires_at": (datetime.now(timezone.utc) + timedelta(days=30)).date().isoformat(),
            },
        )
        source = config["credentials"][connection.secret_ref]
        value = {
            "platform_project_id": str(connection.project_id),
            "instance_id": source["instance_id"],
            "project_id": remote,
            "token": token["token"],
            "bot_user_id": token["user_id"],
            "hook_key": secrets.token_urlsafe(32),
            "target_refs": ["main"],
        }
    value["hook_sha256"] = hashlib.sha256(hook.read_bytes()).hexdigest()
    hook_config = {
        "project_id": str(connection.project_id),
        "remote_project_id": remote,
        "bot_user_id": value["bot_user_id"],
        "hook_key": value["hook_key"],
        "target_refs": ["main"],
        "permit_url": "http://172.17.0.1:18001/api/v1/internal/gitlab/merge-permit",
    }
    # Start restricted bridge relay. Existing tunnel remains host-loopback only.
    subprocess.run([sys.executable, str(ROOT / "infra/dev/gitlab/tunnel.py")], check=True)
    image = json.loads((PRIVATE / "images.json").read_text())["JOB_IMAGE"]
    present = subprocess.run([*DOCKER, "inspect", "appsec-gitlab-merge-relay"], capture_output=True)
    if present.returncode == 0:
        docker("rm", "-f", "appsec-gitlab-merge-relay")
    docker(
        "run",
        "-d",
        "--name",
        "appsec-gitlab-merge-relay",
        "--restart",
        "unless-stopped",
        "--network",
        "host",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--user",
        "65534:65534",
        "--memory",
        "64m",
        "--cpus",
        "0.25",
        image,
        "python",
        "-I",
        "-c",
        (ROOT / "infra/dev/gitlab/merge_relay.py").read_text(),
    )
    wait_relay()
    # Close merge access while replacing the enforcement hook. Direct push always forbidden.
    gl("PUT", f"/projects/{remote}", json={"merge_method": "merge", "squash_option": "never"})

    def protect(merge_level):
        # CE PATCH does not expose access-level updates. The administrator changes
        # the existing rule atomically in Rails, preserving protection throughout.
        ruby = (
            f"p = Project.find({int(remote)}); r = p.protected_branches.find_by!(name: 'main'); "
            "ProtectedBranch.transaction do; "
            "r.push_access_levels.update_all(access_level: 0); "
            f"r.merge_access_levels.update_all(access_level: {int(merge_level)}); "
            "r.update!(allow_force_push: false); end; puts 'AppSec protection updated'"
        )
        docker("exec", "appsec-gitlab", "gitlab-rails", "runner", ruby)
        rule = gl("GET", f"/projects/{remote}/protected_branches/main")
        assert all(r["access_level"] == 0 for r in rule["push_access_levels"])
        assert all(r["access_level"] == merge_level for r in rule["merge_access_levels"])

    protect(0)
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        for name, data, mode in [
            ("custom_hooks/pre-receive", hook.read_bytes(), 0o700),
            ("custom_hooks/appsec.json", json.dumps(hook_config).encode(), 0o600),
        ]:
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), mode
            info.uname = info.gname = "git"
            tar.addfile(info, io.BytesIO(data))
    docker(
        "exec",
        "-i",
        "--user",
        "git",
        "appsec-gitlab",
        "/opt/gitlab/embedded/bin/gitaly",
        "hooks",
        "set",
        "--storage",
        "default",
        "--repository",
        repo,
        "--config",
        "/var/opt/gitlab/gitaly/config.toml",
        input=archive.getvalue(),
    )
    merge_config["merge_credentials"][reference] = value
    private_json(merge_path, merge_config)
    with transaction.atomic():
        p = Project.objects.select_for_update(no_key=True).get(id=connection.project_id)
        actor = get_user_model().objects.get(username="owner")
        old = MergeBroker.objects.filter(connection=connection).first()
        broker, _ = MergeBroker.objects.update_or_create(
            connection=connection,
            defaults={
                "connection_revision": connection.revision,
                "issued_by": actor,
                "secret_ref": reference,
                "target_ref": "main",
                "enabled": True,
                "revision": old.revision + 1 if old else 1,
            },
        )
        AuditEvent.objects.create(
            project=p, actor=actor, action="merge.broker_installed", resource_id=broker.id
        )
    protect(40)
    print(
        "Dedicated GitLab project: managed merge hook and separate broker installed; direct push disabled."
    )


if __name__ == "__main__":
    main()
