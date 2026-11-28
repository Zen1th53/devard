"""Real TLS API login recipes through API -> registered worker -> isolated fixture."""

import copy
import json
import os
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "infra/dev"), str(ROOT / "apps/api")]
from configure_dast import IMAGES, guest, podman  # noqa: E402


def provision():
    state = json.loads((ROOT / ".local/dast-tls-state.json").read_text())
    config_path = ROOT / ".local/dast.json"
    config = json.loads(config_path.read_text())
    original_binding = config["networks"][state["network_ref"]]
    ref = "local-api-auth-" + state["project_id"][:8]
    network = "appsec-dast-api-auth-" + state["project_id"][:8]
    target = network + "-target"
    if podman("network", "inspect", network, check=False).returncode:
        podman("network", "create", "--internal", network)
    if podman("inspect", target, check=False).returncode:
        original = json.loads(podman("inspect", original_binding["target_container"]).stdout)[0]
        mounts = []
        for destination in ["/fixture/token", "/fixture/tls.crt", "/fixture/tls.key"]:
            source = next(
                m["Source"] for m in original["Mounts"] if m["Destination"] == destination
            )
            mounts += ["--volume", source + ":" + destination + ":ro,Z"]
        uid = guest("id", "-u").stdout.decode().strip()
        gid = guest("id", "-g").stdout.decode().strip()
        podman(
            "run",
            "-d",
            "--name",
            target,
            "--label",
            "io.appsec.fixture=api-auth-workflow-v1",
            "--pull=never",
            "--http-proxy=false",
            "--network",
            network,
            "--network-alias",
            "appsec-target",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--userns=keep-id",
            "--user",
            uid + ":" + gid,
            "--pids-limit=64",
            "--memory=128m",
            "--cpus=0.25",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=32m",
            "--volume",
            "/workspace/services/dast/fixture.py:/fixture/server.py:ro,Z",
            *mounts,
            "--entrypoint",
            "python3",
            IMAGES["fixture"],
            "/fixture/server.py",
        )
    binding = copy.deepcopy(original_binding)
    binding.update(network=network, target_container=target, allowed_modes=["workflow", "active"])
    binding["auth"]["api-auth-wrong-password"] = {
        **binding["auth"]["acceptance-form"],
        "value": "synthetic-deliberately-wrong-password",
    }
    config["networks"][ref] = binding
    config_path.write_text(json.dumps(config, indent=2) + "\n")
    config_path.chmod(0o600)
    return state["project_id"], ref, binding


def main():
    os.chdir(ROOT)
    project, ref, binding = provision()
    if "--provision-only" in sys.argv:
        print("Isolated TLS API-login fixture and binding ready")
        return
    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    os.environ["DJANGO_SETTINGS_MODULE"] = "config.settings"
    import django

    django.setup()
    from core.dast_models import DastRun, DastTarget
    from django.contrib.auth import get_user_model
    from rest_framework.test import APIClient

    owner = APIClient()
    owner.force_authenticate(get_user_model().objects.get(username="owner"))
    reviewer = APIClient()
    reviewer.force_authenticate(get_user_model().objects.get(username="merge-security-approver"))
    prefix = "/api/v1/projects/" + project + "/dast"
    recipe = json.loads((ROOT / "tests/fixtures/dast/api-auth-workflow.json").read_text())
    base = json.loads((ROOT / "tests/fixtures/dast/stateful-orders.json").read_text())
    evidence = {
        "project_id": project,
        "network_ref": ref,
        "real_tls_registered_worker": True,
        "runs": [],
    }
    cases = [
        ("bearer", "workflow"),
        ("bearer_baseline", "baseline"),
        ("cookie", "healthcheck"),
        ("wrong_password", "healthcheck"),
        ("wrong_identity", "healthcheck"),
        ("missing_token", "healthcheck"),
    ]
    active_only = "--active-only" in sys.argv
    if active_only:
        cases = [("active_" + scanner, "active") for scanner in ["zap", "nuclei", "nikto"]]
    for variant, mode in cases:
        spec = copy.deepcopy(base)
        if mode in {"baseline", "active"}:
            spec = {"openapi": "3.1.0", "paths": {"/private": {"get": {}}}}
        auth = copy.deepcopy(recipe)
        auth_ref = "acceptance-form"
        if variant == "cookie":
            auth["steps"][1]["extract"] = {
                "sessionValue": {"source": "cookie", "cookie": "session"}
            }
            auth["result"] = {
                "type": "cookie",
                "variable": "sessionValue",
                "cookie_name": "session",
            }
        if variant == "wrong_password":
            auth_ref = "api-auth-wrong-password"
        if variant == "wrong_identity":
            auth["verify"]["expected"] = "different-user"
        if variant == "missing_token":
            auth["steps"][1]["extract"]["accessToken"]["pointer"] = "/not_present"
        spec["x-asoc-auth-workflow"] = auth
        name = "API login scenario · " + variant
        existing = DastTarget.objects.filter(
            project_id=project, network_ref=ref, name=name, openapi=spec, auth_ref=auth_ref
        ).first()
        if existing:
            tid = str(existing.id)
        else:
            reply = owner.post(
                prefix + "/targets",
                {
                    "name": name,
                    "network_ref": ref,
                    "auth_ref": auth_ref,
                    "max_rps": 5,
                    "openapi": spec,
                },
                format="json",
            )
            assert reply.status_code == 201, reply.data
            tid = str(reply.data["id"])
        approval = reviewer.post(
            prefix + "/targets/" + tid + "/approve",
            {"reason": "Automated acceptance of local HTTPS login fixture; no external target"},
            format="json",
        )
        assert approval.status_code == 200, approval.data
        reply = owner.post(
            prefix + "/runs",
            {
                "target_id": tid,
                "scanner": variant.removeprefix("active_") if active_only else "zap",
                "mode": mode,
                **({"timeout_seconds": 60} if active_only else {}),
            },
            format="json",
            HTTP_IDEMPOTENCY_KEY="auth-workflow-" + str(uuid.uuid4()),
        )
        assert reply.status_code == 201, reply.data
        deadline = time.monotonic() + 240
        while time.monotonic() < deadline:
            run = DastRun.objects.get(pk=reply.data["id"])
            if run.status not in ["running", "queued"]:
                break
            time.sleep(1)
        positive = active_only or variant in ["bearer", "bearer_baseline", "cookie"]
        expected_statuses = (
            {"completed", "partial"} if active_only else {"completed" if positive else "failed"}
        )
        assert run.status in expected_statuses, (
            variant,
            run.status,
            run.diagnostic_code,
            run.health,
        )
        assert run.health.get("auth_verified") is positive, (variant, run.health)
        assert run.health["auth_workflow"]["verified"] is positive
        if positive:
            assert all(s["outcome"] == "passed" for s in run.health["auth_workflow"]["steps"])
        if variant == "bearer":
            assert all(s["outcome"] == "passed" for s in run.health["workflow"])
        if active_only:
            assert run.health["active"]["rules"] > 0, run.health
            assert run.health["active"]["forwarded"] > 0, run.health
        serialized = json.dumps(run.health)
        for profile in binding["auth"].values():
            if profile.get("value"):
                assert profile["value"] not in serialized
        evidence["runs"].append(
            {
                "variant": variant,
                "target_id": tid,
                "run_id": str(run.id),
                "status": run.status,
                "diagnostic_code": run.diagnostic_code,
                "health": run.health,
            }
        )
    output = ROOT / (
        ".local/evidence/dast-api-auth-active.json"
        if active_only
        else ".local/evidence/dast-api-auth-workflow.json"
    )
    output.write_text(json.dumps(evidence, indent=2) + "\n")
    output.chmod(0o600)
    print(
        "Real TLS API-auth active engines verified; safe evidence saved"
        if active_only
        else "Real TLS API-auth scenarios passed: bearer CRUD and ZAP baseline, cookie, bad credentials, wrong identity and missing token; safe evidence saved"
    )


if __name__ == "__main__":
    main()
