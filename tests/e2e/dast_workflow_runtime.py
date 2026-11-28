"""Real API -> registered Linux worker -> isolated stateful HTTP fixture acceptance."""

import json
import os
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "infra/dev"), str(ROOT / "apps/api")]
from configure_dast import IMAGES, guest, podman  # noqa: E402


def main():
    os.chdir(ROOT)
    state = json.loads((ROOT / ".local/dast-state.json").read_text())
    config_path = ROOT / ".local/dast.json"
    config = json.loads(config_path.read_text())
    old = config["networks"][state["network_ref"]]
    ref = "local-workflow-" + state["project_id"][:8]
    network = "appsec-dast-workflow-" + state["project_id"][:8]
    target = network + "-target"
    if podman("network", "inspect", network, check=False).returncode:
        podman("network", "create", "--internal", network)
    if podman("inspect", target, check=False).returncode:
        original = json.loads(podman("inspect", old["target_container"]).stdout)[0]
        token = next(
            m["Source"] for m in original["Mounts"] if m["Destination"] == "/fixture/token"
        )
        uid = guest("id", "-u").stdout.decode().strip()
        gid = guest("id", "-g").stdout.decode().strip()
        podman(
            "run",
            "-d",
            "--name",
            target,
            "--label",
            "io.appsec.fixture=stateful-workflow-v1",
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
            "--volume",
            token + ":/fixture/token:ro,Z",
            "--entrypoint",
            "python3",
            IMAGES["fixture"],
            "/fixture/server.py",
        )
    config["networks"][ref] = {
        **old,
        "network": network,
        "target_container": target,
        "allowed_modes": ["workflow"],
    }
    config_path.write_text(json.dumps(config, indent=2) + "\n")
    config_path.chmod(0o600)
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
    prefix = "/api/v1/projects/" + state["project_id"] + "/dast"
    base_spec = json.loads((ROOT / "tests/fixtures/dast/stateful-orders.json").read_text())
    evidence = {"project_id": state["project_id"], "real_registered_linux_worker": True, "runs": []}
    for variant in ["success", "assertion_failure", "missing_extraction"]:
        spec = json.loads(json.dumps(base_spec))
        if variant == "assertion_failure":
            spec["x-asoc-workflow"]["steps"][1]["assertions"][0]["value"] = "unexpected-id"
        if variant == "missing_extraction":
            spec["x-asoc-workflow"]["steps"][1]["extract"] = {
                "absent": {"source": "json", "pointer": "/not_present"}
            }
        existing = DastTarget.objects.filter(
            project_id=state["project_id"],
            network_ref=ref,
            name="API workflow · Orders CRUD · " + variant,
            openapi=spec,
        ).first()
        if existing:
            tid = str(existing.id)
        else:
            response = owner.post(
                prefix + "/targets",
                {
                    "name": "API workflow · Orders CRUD · " + variant,
                    "network_ref": ref,
                    "auth_ref": "acceptance-bearer",
                    "max_rps": 5,
                    "openapi": spec,
                },
                format="json",
            )
            assert response.status_code == 201, response.data
            tid = str(response.data["id"])
        approved = reviewer.post(
            prefix + "/targets/" + tid + "/approve",
            {
                "reason": "Automated local acceptance: isolated synthetic orders, stateful data bindings and cleanup"
            },
            format="json",
        )
        assert approved.status_code == 200, approved.data
        reply = owner.post(
            prefix + "/runs",
            {"target_id": tid, "scanner": "zap", "mode": "workflow"},
            format="json",
            HTTP_IDEMPOTENCY_KEY="workflow-proof-" + str(uuid.uuid4()),
        )
        assert reply.status_code == 201, reply.data
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            run = DastRun.objects.get(pk=reply.data["id"])
            if run.status not in ["queued", "running"]:
                break
            time.sleep(1)
        assert run.status == ("completed" if variant == "success" else "partial"), (
            run.status,
            run.diagnostic_code,
            run.health,
        )
        steps = run.health["workflow"]
        assert steps[3]["outcome"] == "passed", steps
        if variant == "success":
            assert all(s["outcome"] == "passed" for s in steps) and steps[-1]["status"] == 404
        else:
            assert steps[1]["diagnostic"] == (
                "assertion_failed" if variant == "assertion_failure" else "extraction_failed"
            )
            assert steps[2]["outcome"] == "skipped"
        evidence["runs"].append(
            {
                "variant": variant,
                "target_id": tid,
                "run_id": str(run.id),
                "status": run.status,
                "health": run.health,
            }
        )
    output = ROOT / ".local/evidence/dast-stateful-workflow.json"
    output.write_text(json.dumps(evidence, indent=2) + "\n")
    output.chmod(0o600)
    print(
        "Stateful workflow: real worker passed success, failed assertion, missing extraction, dependent skips and cleanup; evidence saved"
    )


if __name__ == "__main__":
    main()
