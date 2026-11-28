"""Observe an approved HTTPS deployment identity through the runner gateway."""

import json
import re
import secrets
import shutil
import tempfile
import time
import uuid
from datetime import datetime
from pathlib import Path


def timestamp(value):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def probe(config, boundary_factory=None):
    if boundary_factory is None:
        from zap_wrapper import Boundary

        boundary_factory = Boundary
    if (
        not config["origin"].startswith("https://")
        or config.get("connection", {}).get("mode") != "existing"
    ):
        raise ValueError("deployment_probe_failed")
    definition = config["deployment_probe"]
    challenge = config["challenge"]
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", challenge):
        raise ValueError("deployment_probe_failed")
    boundary = boundary_factory(config)
    boundary.login()
    if config.get("auth"):
        boundary.identity(True)
    boundary.allowed_headers.update({"x-asoc-deployment-challenge", "cache-control"})
    status, _, raw, _ = boundary.fetch(
        definition["path"],
        headers={"X-ASOC-Deployment-Challenge": challenge, "Cache-Control": "no-cache, no-store"},
    )
    if status != 200 or len(raw) > 16384:
        raise ValueError("deployment_probe_failed")
    data = json.loads(raw)
    result = {
        "repository": data[definition["repository_field"]],
        "commit_sha": data[definition["commit_field"]],
        "image_id": data[definition["image_field"]],
        "deployment_id": data[definition["deployment_id_field"]],
        "challenge": data[definition["challenge_field"]],
        "observed_at": time.time(),
    }
    if (
        result["repository"] != definition["repository"]
        or result["deployment_id"] != definition["expected_deployment_id"]
        or result["challenge"] != challenge
        or not isinstance(result["commit_sha"], str)
        or not re.fullmatch(r"[a-f0-9]{40,64}", result["commit_sha"])
        or not isinstance(result["image_id"], str)
        or not re.fullmatch(
            r"(?:[A-Za-z0-9][A-Za-z0-9._:/-]*@)?sha256:[a-f0-9]{64}", result["image_id"]
        )
    ):
        raise ValueError("deployment_changed")
    return result


def verify_observation(observed, expected, now=None):
    if timestamp(expected["expires_at"]) <= (time.time() if now is None else now):
        raise ValueError("deployment_expired")
    if any(
        observed.get(key) != expected.get(key)
        for key in ["repository", "commit_sha", "image_id", "deployment_id"]
    ):
        raise ValueError("deployment_changed")
    return {
        key: expected[key]
        for key in ["id", "repository", "commit_sha", "image_id", "deployment_id"]
    }


def failure(expected, error, before_verified=False):
    code = str(error)
    if code not in {"deployment_probe_failed", "deployment_changed", "deployment_expired"}:
        code = "deployment_probe_failed"
    receipt = {
        key: expected[key]
        for key in ["id", "repository", "commit_sha", "image_id", "deployment_id"]
    }
    return {
        "status": "failed",
        "diagnostic_code": code,
        "results": [],
        "health": {
            "auth_verified": False,
            "deployment_attestation": {
                **receipt,
                "before_verified": before_verified,
                "after_verified": False,
            },
        },
    }


def observe(lease, check=lambda: None, challenge=None):
    from . import runtime
    from .environments import require_image

    image = lease["runtime_image"]
    require_image(image)
    check()
    with tempfile.TemporaryDirectory(prefix="asoc-deployment-") as directory:
        workspace = Path(directory)
        workspace.chmod(0o700)
        for filename in [
            "deployment_probe.py",
            "zap_wrapper.py",
            "workflow.py",
            "request_bodies.py",
            "postman_scripts.py",
            "auth_workflow.py",
            "operations.py",
            "network_gateway.py",
        ]:
            shutil.copyfile(Path(__file__).with_name(filename), workspace / filename)
        from .script_runtime import stage

        stage(workspace)
        config = {
            key: lease.get(key)
            for key in ["origin", "connection", "auth", "tls_ca_pem", "deployment_probe"]
        }
        config.update(
            max_rps=lease.get("max_rps", lease.get("profile", {}).get("max_rps", 1)),
            paths=[lease["deployment_probe"]["path"]],
            mode="healthcheck",
            challenge=challenge or secrets.token_urlsafe(32),
        )
        (workspace / "config.json").write_text(json.dumps(config))
        (workspace / "config.json").chmod(0o600)
        name = "asoc-deployment-" + uuid.uuid4().hex
        try:
            output = runtime.command(
                [
                    "run",
                    "--rm",
                    "--name",
                    name,
                    "--pull=never",
                    "--network",
                    lease["network"],
                    "--read-only",
                    "--cap-drop=ALL",
                    "--security-opt=no-new-privileges",
                    "--pids-limit=64",
                    "--memory=256m",
                    "--cpus=1",
                    "--volume",
                    str(workspace) + ":/work:ro,Z",
                    "--entrypoint",
                    "python3",
                    image,
                    "/work/deployment_probe.py",
                ],
                timeout=130,
            )
            result = json.loads(output)
            if result.get("error"):
                raise runtime.BoundaryError(
                    result["error"]
                    if result["error"] in {"deployment_probe_failed", "deployment_changed"}
                    else "deployment_probe_failed"
                )
            check()
            return result
        finally:
            try:
                runtime.command(["rm", "--force", name])
            except runtime.BoundaryError:
                pass


if __name__ == "__main__":
    try:
        result = probe(json.loads(Path("/work/config.json").read_text()))
    except Exception:
        result = {"error": "deployment_probe_failed"}
    print(json.dumps(result))
