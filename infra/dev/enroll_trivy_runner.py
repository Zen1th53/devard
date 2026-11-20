"""Enroll the dedicated Trivy-only project worker after server wiring is activated.

Does not rotate or broaden existing static/DAST identities and does not restart
those workers. Source sync and control-plane activation are separate operations.
"""

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def private(path, value):
    fd = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as out:
        json.dump(value, out, indent=2)
    path.chmod(0o600)


def enroll_worker(slug, scanners):
    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    sys.path.insert(0, str(ROOT / "apps/api"))
    import django

    django.setup()
    from core.runner_identities import Rotate, Runners
    from core.runner_models import RunnerIdentity
    from django.contrib.auth import get_user_model
    from rest_framework.test import APIRequestFactory, force_authenticate

    state = json.loads((ROOT / ".local/gitlab-selfhosted/state.json").read_text())
    project = state["project_id"]
    path = ROOT / f".local/{slug}-runner-identity.json"
    saved = json.loads(path.read_text()) if path.exists() else {}
    row = RunnerIdentity.objects.filter(
        project_id=project, name=f"local-linux-{slug}", revoked_at__isnull=True
    ).first()
    if (
        not row
        or str(row.id) != saved.get("id")
        or hashlib.sha256(saved.get("token", "").encode()).hexdigest() != row.token_sha256
    ):
        request = APIRequestFactory().post(
            "/", {} if row else {"name": f"local-linux-{slug}", "scanners": scanners}, format="json"
        )
        force_authenticate(request, user=get_user_model().objects.get(username="owner"))
        response = (
            Rotate.as_view()(request, id=project, runner_id=row.id)
            if row
            else Runners.as_view()(request, id=project)
        )
        if response.status_code not in {200, 201}:
            raise SystemExit("Server does not admit the requested worker identity")
        saved = {
            "id": str(response.data["runner"]["id"]),
            "token": response.data["token"],
            "scanners": scanners,
        }
        private(path, saved)
    bundle = json.loads((ROOT / ".local/scanner-profile.json").read_text())
    bundle["additional_scanners"] = {}
    for scanner in scanners:
        approved_path = os.environ.get(f"APPSEC_{scanner.upper()}_PROFILE")
        if not approved_path:
            raise SystemExit(f"Activate the approved {scanner} profile first")
        bundle["additional_scanners"][scanner] = json.loads(Path(approved_path).read_text())
    profile = ROOT / f".local/{slug}-scanner-profile.json"
    private(profile, bundle)
    credentials = ROOT / f".local/{slug}-runner-env.json"
    private(credentials, {"APPSEC_RUNNER_IDENTITIES_JSON": json.dumps([saved])})
    lima = str(ROOT / ".local/vm-tools/bin/limactl")
    env = {**os.environ, "LIMA_HOME": str(ROOT / ".local/lima")}
    base = [lima, "shell", "--workdir=/workspace", "appsec", "--"]
    home = subprocess.check_output(base + ["sh", "-c", 'printf %s "$HOME"'], env=env, text=True)
    for source, destination in [
        (profile, home + f"/.config/appsec/{slug}-scanner-profile.json"),
        (credentials, home + f"/.config/appsec/{slug}-runner-env.json"),
        (
            ROOT / f"infra/dev/appsec-{slug}.service",
            home + f"/.config/systemd/user/appsec-{slug}.service",
        ),
    ]:
        subprocess.run(
            [lima, "copy", str(source), "appsec:" + destination],
            env=env,
            check=True,
            stdout=subprocess.DEVNULL,
        )
    subprocess.run(
        base
        + [
            "chmod",
            "600",
            home + f"/.config/appsec/{slug}-runner-env.json",
            home + f"/.config/appsec/{slug}-scanner-profile.json",
        ],
        env=env,
        check=True,
    )
    for args in [
        ["daemon-reload"],
        ["enable", f"appsec-{slug}.service"],
        ["restart", f"appsec-{slug}.service"],
        ["is-active", f"appsec-{slug}.service"],
    ]:
        subprocess.run(
            base + ["systemctl", "--user", *args], env=env, check=True, stdout=subprocess.DEVNULL
        )
    print(f"Project-scoped {slug} worker is active")


if __name__ == "__main__":
    enroll_worker("trivy", ["trivy"])
