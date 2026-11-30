"""Enroll and start the separate project-scoped local DAST Linux worker.

Requires migrations, approved internal fixture config and the existing API tunnel.
Never prints a registry token, capability or application authorization credential.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--active", action="store_true", help="Enroll a separate active DAST worker including Nikto"
    )
    parser.add_argument("--actor", default="owner", help="Authorized account registering the worker")
    parser.add_argument("--worker-suffix", default="", help="Separate worker/service name suffix")
    args = parser.parse_args()
    if args.worker_suffix and not re.fullmatch(r"[a-z0-9-]{1,40}", args.worker_suffix):
        parser.error("worker-suffix must contain lowercase letters, digits or hyphens")
    suffix = "-" + args.worker_suffix if args.worker_suffix else ("-active" if args.active else "")
    worker_name = "local-dast" + suffix + "-worker"
    unit_name = "appsec-dast" + suffix + ".service"
    identity_name = "dast" + suffix + "-identity.json"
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
    path = ROOT / (".local/dast" + suffix + "-runner-identity.json")
    scanners = ["nuclei", "zap", "nikto"] if args.active else state["scanners"]
    saved = json.loads(path.read_text()) if path.exists() else {}
    row = RunnerIdentity.objects.filter(
        project_id=project_id, name=worker_name, revoked_at__isnull=True
    ).first()
    if (
        not row
        or str(row.id) != saved.get("id")
        or hashlib.sha256(saved.get("token", "").encode()).hexdigest() != row.token_sha256
    ):
        request = APIRequestFactory().post(
            "/",
            {} if row else {"name": worker_name, "scanners": scanners},
            format="json",
        )
        force_authenticate(request, user=get_user_model().objects.get(username=args.actor))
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
    unit_source = ROOT / ".local" / unit_name
    unit_source.write_text(
        (ROOT / "infra/dev/appsec-dast.service")
        .read_text()
        .replace("dast-identity.json", identity_name)
    )
    for source, destination in [
        (path, home + "/.config/appsec/" + identity_name),
        (
            unit_source,
            home + "/.config/systemd/user/" + unit_name,
        ),
    ]:
        subprocess.run(
            [str(LIMA), "copy", str(source), "appsec:" + destination],
            env=ENV,
            check=True,
            stdout=subprocess.DEVNULL,
        )
    guest("chmod", "600", home + "/.config/appsec/" + identity_name)
    guest("systemctl", "--user", "daemon-reload")
    guest("systemctl", "--user", "enable", unit_name)
    guest("systemctl", "--user", "restart", unit_name)
    assert guest("systemctl", "--user", "is-active", unit_name).stdout.strip() == b"active"
    print("Project-scoped DAST identity installed privately; Linux worker active")


if __name__ == "__main__":
    main()
