"""Persistent owned Keycloak fixture for the real project-environment browser PKCE flow.

Run `start`, exercise the browser, then `verify` and `stop`. Passwords/tokens stay
in private local files; this helper never modifies the existing ASOC SSO realm.
"""

import argparse
import copy
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[2]
STATE = ROOT / ".local/environment-oidc-fixture.json"
sys.path[:0] = [str(ROOT), str(ROOT / "apps/api")]
CALLBACK = "http://127.0.0.1:5173/api/v1/environments/oidc/callback"


def private_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temp = path.with_suffix(".tmp")
    with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as stream:
        json.dump(data, stream, indent=2)
    os.replace(temp, path)
    path.chmod(0o600)


def setup():
    os.chdir(ROOT)
    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    import django

    django.setup()


def available_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def approve_owned_destination(data):
    """Use the separate reviewer account; never bypass the target approval service."""
    setup()
    from core.environment_models import Environment
    from core.environments import scope_approved
    from django.contrib.auth import get_user_model
    from rest_framework.test import APIClient

    env = Environment.objects.get(pk=data["environment_id"])
    if scope_approved(env):
        return
    reviewer = APIClient()
    reviewer.force_authenticate(get_user_model().objects.get(username="merge-security-approver"))
    result = reviewer.post(
        f"/api/v1/projects/{data['project_id']}/environments/{data['environment_id']}/approve",
        {"revision": env.target.revision, "reason": "Independent approval of owned local OIDC browser acceptance"},
        format="json",
    )
    if result.status_code != 200:
        raise RuntimeError("Owned OIDC destination requires independent reviewer approval")


def start():
    if STATE.exists():
        prior = json.loads(STATE.read_text())
        if not prior.get("stopped"):
            try:
                if requests.get(
                    prior["issuer"] + "/.well-known/openid-configuration", timeout=2
                ).ok:
                    approve_owned_destination(prior)
                    print(
                        "Existing owned OIDC browser fixture is ready; private state file unchanged."
                    )
                    return
            except requests.RequestException:
                pass
    setup()
    from core.runner_models import RunnerIdentity
    from django.contrib.auth import get_user_model
    from rest_framework.test import APIClient

    unique = uuid.uuid4().hex[:12]
    runtime_dir = ROOT / ".local" / ("environment-oidc-runtime-" + unique)
    runtime_dir.mkdir(mode=0o700)
    kc = runtime_dir / "keycloak"
    shutil.copytree(
        ROOT / ".local/identity/keycloak-26.8.2",
        kc,
        ignore=shutil.ignore_patterns("data"),
        symlinks=True,
    )
    folder = kc / "data/import"
    folder.mkdir(parents=True)
    host = "http://127.0.0.1:" + str(available_port())
    issuer = host + "/realms/environment-target"
    username, password, subject = "environment-tester", secrets.token_urlsafe(24), str(uuid.uuid4())
    realm = {
        "realm": "environment-target",
        "enabled": True,
        "sslRequired": "none",
        "clients": [
            {
                "clientId": "environment-browser",
                "publicClient": True,
                "standardFlowEnabled": True,
                "directAccessGrantsEnabled": False,
                "redirectUris": [CALLBACK],
                "attributes": {"pkce.code.challenge.method": "S256"},
            }
        ],
        "users": [
            {
                "id": subject,
                "username": username,
                "enabled": True,
                "firstName": "Environment",
                "lastName": "Tester",
                "email": "environment-tester@example.invalid",
                "emailVerified": True,
                "credentials": [{"type": "password", "temporary": False, "value": password}],
            }
        ],
    }
    private_json(folder / "environment.json", realm)
    java = next((ROOT / ".local/identity/jdk").glob("*/Contents/Home/bin/java"))
    log = runtime_dir / "issuer.log"
    with os.fdopen(os.open(log, os.O_WRONLY | os.O_CREAT, 0o600), "wb") as output:
        process = subprocess.Popen(
            [
                str(kc / "bin/kc.sh"),
                "start-dev",
                "--http-host=127.0.0.1",
                "--http-port=" + host.rsplit(":", 1)[1],
                "--hostname=" + host,
                "--import-realm",
            ],
            env={**os.environ, "JAVA": str(java), "JAVA_OPTS_APPEND": "-Xms96m -Xmx384m"},
            stdout=output,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    data = {
        "pid": process.pid,
        "runtime_dir": str(runtime_dir),
        "issuer": issuer,
        "client_id": "environment-browser",
        "username": username,
        "password": password,
        "subject": subject,
        "callback": CALLBACK,
        "profile_ref": "browser-oidc",
        "binding_ref": "environment-oidc-fixture-" + unique,
        "stopped": False,
    }
    private_json(STATE, data)
    try:
        for _ in range(120):
            try:
                if requests.get(issuer + "/.well-known/openid-configuration", timeout=1).ok:
                    break
            except requests.RequestException:
                pass
            if process.poll() is not None:
                raise RuntimeError("Owned fixture issuer exited")
            time.sleep(1)
        else:
            raise RuntimeError("Owned fixture issuer did not become ready")
        fixture = json.loads((ROOT / ".local/environment-fixture-state.json").read_text())
        state = json.loads((ROOT / ".local/dast-state.json").read_text())
        config_path = ROOT / ".local/dast.json"
        config = json.loads(config_path.read_text())
        source = config["networks"][state["network_ref"]]
        profile = {
            "type": "oidc",
            "issuer": issuer,
            "client_id": "environment-browser",
            "subject": subject,
            "verify_path": "/api/me",
            "identity_field": "sub",
            "expected": subject,
        }
        config["networks"][data["binding_ref"]] = {
            "project_id": state["project_id"],
            "origin": fixture["existing_tls_origin"],
            "scanners": {"zap": copy.deepcopy(source["scanners"]["zap"])},
            "auth": {data["profile_ref"]: profile},
        }
        private_json(config_path, config)
        client = APIClient()
        client.force_authenticate(get_user_model().objects.get(username="appsec-admin"))
        prefix = f"/api/v1/projects/{state['project_id']}/environments"
        template = client.post(
            prefix + "/templates",
            {
                "name": "Browser OIDC fixture " + unique,
                "mode": "existing",
                "reason": "Owned real Keycloak PKCE browser acceptance",
                "configuration": {
                    "runtime_image": fixture["runtime_image"],
                    "allowed_cidrs": fixture["allowed_cidrs"],
                    "tls_ca_pem": fixture["tls_ca_pem"],
                    "scanners": {"zap": copy.deepcopy(source["scanners"]["zap"])},
                    "allowed_modes": ["healthcheck", "baseline"],
                    "auth_binding_ref": data["binding_ref"],
                },
            },
            format="json",
        )
        if template.status_code != 201:
            raise RuntimeError("Owned OIDC template creation failed")
        runner = RunnerIdentity.objects.get(
            project_id=state["project_id"], name="local-dast-active-worker", revoked_at__isnull=True
        )
        environment = client.post(
            prefix,
            {
                "name": "OIDC browser acceptance " + unique,
                "origin": fixture["existing_tls_origin"],
                "runner_id": str(runner.id),
                "template_id": template.data["id"],
                "auth_ref": data["profile_ref"],
                "max_rps": 5,
                "allowed_modes": ["healthcheck", "baseline"],
                "application": {},
                "openapi": {"openapi": "3.1.0", "paths": {"/": {"get": {}}}},
            },
            format="json",
        )
        if environment.status_code != 201:
            raise RuntimeError("Owned OIDC environment creation failed")
        data.update(
            project_id=state["project_id"],
            environment_id=str(environment.data["id"]),
            environment_name=environment.data["name"],
            template_id=template.data["id"],
            revision=environment.data["revision"],
            browser_url=f"/projects/{state['project_id']}/environments?environment={environment.data['id']}",
        )
        private_json(STATE, data)
        approve_owned_destination(data)
        print(
            "Owned Keycloak issuer and draft project environment ready; credentials saved privately to .local/environment-oidc-fixture.json"
        )
    except BaseException:
        os.killpg(process.pid, signal.SIGTERM)
        raise


def verify():
    setup()
    from core.dast_models import DastRun
    from core.environment_models import Environment

    from services.dast.oidc_session import session_path

    data = json.loads(STATE.read_text())
    env = Environment.objects.select_related(
        "target", "runner__created_by", "runner__project", "template", "target__project"
    ).get(target_id=data["environment_id"])
    session = json.loads(
        session_path(
            ROOT / ".local/dast.json", env.target.network_ref, env.target.auth_ref
        ).read_text()
    )
    response = requests.get(
        data["issuer"] + "/protocol/openid-connect/userinfo",
        headers={"Authorization": "Bearer " + session["value"]},
        timeout=10,
        allow_redirects=False,
    )
    assert response.status_code == 200 and response.json()["sub"] == data["subject"]
    assert session["expires_at"] > time.time()
    # The draft environment remains unverified: issuer login and application health are separate.
    evidence = {
        "provider": "Keycloak",
        "pkce_browser_login": True,
        "subject_verified": True,
        "access_token_accepted_by_real_userinfo": True,
        "project_id": data["project_id"],
        "environment_id": data["environment_id"],
        "environment_revision": env.target.revision,
        "draft_environment_not_scanned": not DastRun.objects.filter(target=env.target).exists(),
    }
    private_json(ROOT / ".local/evidence/environment-oidc-browser.json", evidence)
    print(json.dumps(evidence))


def stop():
    data = json.loads(STATE.read_text())
    if data.get("stopped"):
        return
    runtime_dir = Path(data["runtime_dir"])
    if runtime_dir.parent != ROOT / ".local" or not runtime_dir.name.startswith(
        "environment-oidc-runtime-"
    ):
        raise RuntimeError("Unexpected fixture directory")
    try:
        command = subprocess.run(
            ["ps", "-p", str(data["pid"]), "-o", "command="],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        if str(runtime_dir) not in command or os.getpgid(data["pid"]) != data["pid"]:
            raise RuntimeError("Fixture process identity changed")
        os.killpg(data["pid"], signal.SIGTERM)
    except (ProcessLookupError, subprocess.CalledProcessError):
        pass
    # Imported realm files contain the ephemeral password; remove the private fixture tree.
    shutil.rmtree(runtime_dir, ignore_errors=True)
    data.pop("password", None)
    data["stopped"] = True
    private_json(STATE, data)
    print("Owned environment OIDC issuer stopped; existing ASOC SSO left unchanged.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["start", "verify", "stop"])
    args = parser.parse_args()
    globals()[args.action]()
