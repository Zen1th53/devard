"""Real registered-worker acceptance on the explicitly configured local fixture only."""

import copy
import hashlib
import json
import os
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "apps/api")]


def verify_launch_limits(admin, prefix, target):
    for scanner, extra in [
        ("zap", {"intensity": "high"}),
        ("zap", {"timeout_seconds": 31}),
        ("nuclei", {"template_groups": ["default-logins"]}),
    ]:
        response = admin.post(
            prefix + "/dast/batches",
            {"target_id": target, "checks": [{"scanner": scanner, "mode": "active", **extra}]},
            format="json",
            HTTP_IDEMPOTENCY_KEY="rejected-" + str(uuid.uuid4()),
        )
        assert response.status_code == 400, response.data


def main():
    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    os.environ["DJANGO_SETTINGS_MODULE"] = "config.settings"
    import django

    django.setup()
    from core.dast_models import DastRun
    from core.environment_models import EnvironmentOperation
    from django.contrib.auth import get_user_model
    from rest_framework.test import APIClient

    fixture = json.loads((ROOT / ".local/environment-fixture-state.json").read_text())
    state = json.loads((ROOT / ".local/dast-state.json").read_text())
    source = json.loads((ROOT / ".local/dast.json").read_text())["networks"][state["network_ref"]]
    # Never accept an arbitrary destination via command line or environment.
    origin = fixture["existing_origin"]
    assert origin == "http://host.containers.internal:18088"
    project = state["project_id"]
    prefix = f"/api/v1/projects/{project}"
    admin = APIClient()
    admin.force_authenticate(get_user_model().objects.get(username="appsec-admin"))
    reviewer = APIClient()
    reviewer.force_authenticate(get_user_model().objects.get(username="merge-security-approver"))
    profiles = {name: copy.deepcopy(source["scanners"][name]) for name in ["zap", "nikto"]}
    active = copy.deepcopy(source["scanners"]["nuclei"]["active"])
    profiles["nuclei"] = {
        **active,
        "controlled_baseline": True,
        "rules_sha256": hashlib.sha256(
            (ROOT / "scanners/adapters/nuclei/headers.json").read_bytes()
        ).hexdigest(),
        "active": active,
    }
    cfg = {
        "runtime_image": fixture["runtime_image"],
        "scanners": profiles,
        "allowed_modes": ["baseline", "healthcheck", "active", "workflow"],
        "allowed_cidrs": fixture["allowed_cidrs"],
        "allowed_images": [],
        "auth_binding_ref": state["network_ref"],
    }
    template = admin.post(
        prefix + "/environments/templates",
        {
            "name": "Delivery acceptance · controlled scanners",
            "mode": "existing",
            "configuration": cfg,
            "reason": "Local fixture verification for project DAST delivery",
        },
        format="json",
    )
    assert template.status_code == 201, template.data
    marker = str(uuid.uuid4())[:8]
    spec = {
        "openapi": "3.1.0",
        "paths": {"/": {"get": {}}},
        "x-asoc-workflow": {
            "version": 1,
            "variables": {},
            "steps": [
                {
                    "name": "Read fixture root",
                    "method": "GET",
                    "path": "/",
                    "expected_status": [200],
                }
            ],
        },
    }
    request = {
        "name": "Delivery acceptance " + marker,
        "origin": origin,
        "ownership": "Own local acceptance fixture; no external service scanning",
        "scanners": ["zap", "nuclei", "nikto"],
        "scan_options": {
            "zap": {"intensity": "low", "timeout_seconds": 30},
            "nuclei": {"timeout_seconds": 30, "template_groups": ["technologies"]},
            "nikto": {"timeout_seconds": 30},
        },
        "allowed_modes": ["baseline", "healthcheck", "active", "workflow"],
        "max_rps": 5,
        "openapi": spec,
    }
    created = admin.post(prefix + "/environment-requests", request, format="json")
    assert created.status_code == 201, created.data
    ep = prefix + "/environment-requests/" + created.data["id"] + "/decision"
    decision = {
        "action": "assign",
        "revision": 1,
        "reason": "Owned local fixture, read-only HTTP scope, 5 RPS",
        "template_id": template.data["id"],
        "allowed_cidrs": fixture["allowed_cidrs"],
        "target_scope": {
            "methods": ["GET", "HEAD", "OPTIONS"],
            "allow_paths": ["/*"],
            "deny_paths": ["/blocked", "/api/admin/*"],
        },
    }
    assert (
        reviewer.post(
            ep,
            {**decision, "target_scope": {**decision["target_scope"], "deny_paths": ["/"]}},
            format="json",
        ).status_code
        == 400
    )
    granted = reviewer.post(ep, decision, format="json")
    assert granted.status_code == 200, granted.data
    target = granted.data["environment_id"]
    operation = admin.post(
        prefix + "/environments/" + target + "/operations", {"kind": "check"}, format="json"
    )
    assert operation.status_code == 201, operation.data
    print(
        "Created approved local target; waiting for registered-worker connection check", flush=True
    )
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        op = EnvironmentOperation.objects.get(pk=operation.data["id"])
        if op.status not in {"queued", "running"}:
            break
        time.sleep(2)
    if op.status in {"queued", "running"}:
        admin.post(
            prefix + "/environments/" + target + "/operations/" + str(op.id) + "/cancel",
            {},
            format="json",
        )
    assert op.status == "completed", {"status": op.status, "checks": op.checks}
    verify_launch_limits(admin, prefix, target)
    checks = [
        {"scanner": "zap", "mode": "baseline"},
        {"scanner": "nuclei", "mode": "baseline"},
        {"scanner": "zap", "mode": "workflow"},
        {"scanner": "zap", "mode": "active"},
        {"scanner": "nuclei", "mode": "active"},
        {"scanner": "nikto", "mode": "active"},
    ]
    batch = admin.post(
        prefix + "/dast/batches",
        {"target_id": target, "checks": checks},
        format="json",
        HTTP_IDEMPOTENCY_KEY="delivery-" + marker,
    )
    assert batch.status_code == 201, batch.data
    batch_id = batch.data["id"]
    deadline = time.monotonic() + 600
    last = None
    try:
        while time.monotonic() < deadline:
            rows = list(DastRun.objects.filter(batch_id=batch_id).order_by("batch_position"))
            status = [r.status for r in rows]
            if status != last:
                print("Batch states: " + ", ".join(status), flush=True)
                last = status
            assert status.count("running") <= 1
            if not any(s in {"queued", "running"} for s in status):
                break
            time.sleep(3)
        assert all(r.status in {"completed", "partial"} for r in rows), [
            (r.scanner, r.profile["mode"], r.status, r.diagnostic_code) for r in rows
        ]
        assert [r.status for r in rows[:3]] == ["completed"] * 3
        assert rows[3].profile["intensity"] == "low"
        evidence = {
            "project_id": project,
            "target_id": target,
            "batch_id": batch_id,
            "real_registered_workers": True,
            "connection_checks": op.checks,
            "runs": [
                {
                    "id": str(r.id),
                    "scanner": r.scanner,
                    "mode": r.profile["mode"],
                    "status": r.status,
                    "coverage": r.coverage,
                    "health": r.health,
                    "intensity": r.profile.get("intensity"),
                }
                for r in rows
            ],
        }
        output = ROOT / ".local/evidence/dast-batch-runtime.json"
        output.write_text(json.dumps(evidence, indent=2, default=str) + "\n")
        print("Real DAST batch acceptance passed: " + str(output), flush=True)
    finally:
        admin.post(prefix + "/dast/batches/" + batch_id + "/cancel", {}, format="json")


if __name__ == "__main__":
    main()
