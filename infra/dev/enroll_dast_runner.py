"""Enroll and start the separate project-scoped local DAST Linux worker.

Requires migrations, approved internal fixture config and the existing API tunnel.
Never prints a registry token, capability or application authorization credential.
"""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main():
    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    sys.path.insert(0, str(ROOT / "apps/api"))
    import django

    django.setup()
    from configure_dast import ENV, LIMA, guest, private_json
    from core.runner_identities import Rotate, Runners
    from core.runner_models import RunnerIdentity
    from django.contrib.auth import get_user_model
    from rest_framework.test import APIRequestFactory, force_authenticate

    state = json.loads((ROOT / ".local/dast-state.json").read_text())
    project_id = state["project_id"]
    path = ROOT / ".local/dast-runner-identity.json"
    saved = json.loads(path.read_text()) if path.exists() else {}
    row = RunnerIdentity.objects.filter(
        project_id=project_id, name="local-dast-worker", revoked_at__isnull=True
    ).first()
    if (
        not row
        or str(row.id) != saved.get("id")
        or hashlib.sha256(saved.get("token", "").encode()).hexdigest() != row.token_sha256
    ):
        request = APIRequestFactory().post(
            "/",
            {} if row else {"name": "local-dast-worker", "scanners": state["scanners"]},
            format="json",
        )
        force_authenticate(request, user=get_user_model().objects.get(username="owner"))
        response = (
            Rotate.as_view()(request, id=project_id, runner_id=row.id)
            if row
            else Runners.as_view()(request, id=project_id)
        )
        if response.status_code not in {200, 201}:
            raise SystemExit("DAST runner enrollment failed")
        saved = {
            "id": str(response.data["runner"]["id"]),
            "token": response.data["token"],
            "scanners": response.data["runner"]["scanners"],
        }
        private_json(path, saved)
    home = guest("sh", "-c", 'printf %s "$HOME"').stdout.decode()
    guest("mkdir", "-p", home + "/.config/appsec", home + "/.config/systemd/user")
    for source, destination in [
        (path, home + "/.config/appsec/dast-identity.json"),
        (
            ROOT / "infra/dev/appsec-dast.service",
            home + "/.config/systemd/user/appsec-dast.service",
        ),
    ]:
        subprocess.run(
            [str(LIMA), "copy", str(source), "appsec:" + destination],
            env=ENV,
            check=True,
            stdout=subprocess.DEVNULL,
        )
    guest("chmod", "600", home + "/.config/appsec/dast-identity.json")
    guest("systemctl", "--user", "daemon-reload")
    guest("systemctl", "--user", "enable", "appsec-dast.service")
    guest("systemctl", "--user", "restart", "appsec-dast.service")
    assert (
        guest("systemctl", "--user", "is-active", "appsec-dast.service").stdout.strip() == b"active"
    )
    print("Project-scoped DAST identity installed privately; Linux worker active")


if __name__ == "__main__":
    main()
