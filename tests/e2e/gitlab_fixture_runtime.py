"""Opt-in protocol fixture + actual worker/scanners/UI; explicitly not real GitLab acceptance."""

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)
config_path = ROOT / ".local/dev-env.json"
original = json.loads(config_path.read_text())
if original.get("APPSEC_GITLAB_CONFIG") or original.get("APPSEC_GITLAB_LOCAL_HTTP"):
    raise SystemExit("Existing GitLab configuration present; fixture will not replace it")
os.environ.update(original)
sys.path.insert(0, str(ROOT / "apps/api"))
sys.path.insert(0, str(ROOT))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
import django  # noqa: E402

django.setup()
from core.models import OrganizationMembership  # noqa: E402
from core.project_services import create_project  # noqa: E402
from django.contrib.auth import get_user_model  # noqa: E402

from tests.gitlab_fixture import gitlab_server  # noqa: E402


def write_config(changes, remove=False):
    current = json.loads(config_path.read_text())
    for key, value in changes.items():
        if remove:
            current.pop(key, None)
        else:
            current[key] = value
    temporary = config_path.with_suffix(".fixture-tmp")
    temporary.write_text(json.dumps(current, indent=2))
    temporary.chmod(0o600)
    temporary.replace(config_path)
    subprocess.run([sys.executable, "infra/dev/restart_control_plane.py"], check=True)
    time.sleep(1)


with tempfile.TemporaryDirectory(prefix="appsec-gitlab-fixture-") as tmp:
    fixture = gitlab_server.__wrapped__(Path(tmp))
    server = next(fixture)
    owner = get_user_model().objects.get(username="owner")
    org = OrganizationMembership.objects.get(user=owner, role="owner").organization
    project = create_project(
        owner,
        org.id,
        "GitLab protocol fixture " + str(int(time.time())),
        technology_stack="Python / npm fixture",
        team_name="Integration test",
    )
    private = Path(tmp) / "gitlab.json"
    private.write_text(
        json.dumps(
            {
                "instances": {"protocol-fixture": {"url": server.url}},
                "credentials": {
                    "fixture-repo": {
                        "platform_project_id": str(project.id),
                        "instance_id": "protocol-fixture",
                        "project_id": 7,
                        "allowed_refs": ["main"],
                        "token": server.token,
                    }
                },
            }
        )
    )
    private.chmod(0o600)
    changes = {"APPSEC_GITLAB_CONFIG": str(private), "APPSEC_GITLAB_LOCAL_HTTP": "1"}
    try:
        write_config(changes)
        (ROOT / ".local/evidence/gitlab-fixture.json").write_text(
            json.dumps(
                {
                    "project_id": str(project.id),
                    "commit_sha": server.first,
                    "real_gitlab_server": False,
                },
                indent=2,
            )
        )
        env = {
            **os.environ,
            "APPSEC_GITLAB_FIXTURE_E2E": "1",
            "PLAYWRIGHT_BROWSERS_PATH": str(ROOT / ".local/browsers"),
        }
        env["PATH"] = os.pathsep.join(
            [
                str(ROOT / ".local/frontend-tools/node_modules/.bin"),
                str(ROOT / ".local/node-v22.23.3-darwin-arm64/bin"),
                env["PATH"],
            ]
        )
        subprocess.run(
            [
                "pnpm",
                "--filter",
                "@appsec/web",
                "exec",
                "playwright",
                "test",
                "gitlab-source.spec.ts",
            ],
            env=env,
            check=True,
            timeout=330,
        )
    finally:
        write_config(changes, remove=True)
        fixture.close()
print(
    "Protocol fixture passed; original runtime settings restored. Real GitLab acceptance remains pending."
)
