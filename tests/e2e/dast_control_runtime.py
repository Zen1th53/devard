"""Actual API->registered Linux worker->two isolated DAST engines->unified Findings."""

import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main():
    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    sys.path.insert(0, str(ROOT / "apps/api"))
    import django

    django.setup()
    from core.models import DastRun, Membership
    from django.contrib.auth import get_user_model
    from rest_framework.test import APIClient

    tls = "--https" in sys.argv
    active = "--active" in sys.argv
    state = json.loads(
        (ROOT / ".local" / ("dast-tls-state.json" if tls else "dast-state.json")).read_text()
    )
    project = state["project_id"]
    owner = get_user_model().objects.get(username="owner")
    from core.project_services import grant_role

    grant_role(owner, project, owner.id, "security_analyst")
    reviewer = get_user_model().objects.get(username="merge-security-approver")
    assert Membership.objects.filter(
        project_id=project, user=reviewer, role="security_approver"
    ).exists()
    c = APIClient()
    c.force_authenticate(owner)
    a = APIClient()
    a.force_authenticate(reviewer)
    prefix = "/api/v1/projects/" + project + "/dast"
    settings = c.get(prefix + "/targets")
    assert settings.status_code == 200, settings.data
    selected = next(
        x for x in settings.data["bindings"] if x["network_ref"] == state["network_ref"]
    )
    auth = next(x for x in selected["auth_refs"] if ("form" if tls else "bearer") in x)
    target_input = {
        "name": "Authenticated isolated acceptance " + str(int(time.time())),
        "network_ref": state["network_ref"],
        "auth_ref": auth,
        "max_rps": 5,
        "openapi": {
            "openapi": "3.0.3",
            "info": {"title": "Approved fixture", "version": "1"},
            "servers": [{"url": selected["origin"]}],
            "paths": {
                "/private": {"get": {"responses": {"200": {"description": "Expected identity"}}}}
            },
        },
    }
    if active:
        target_input["openapi"]["paths"]["/workflow"] = {
            method: {
                "requestBody": {"content": {"application/json": {"example": {"test": "asoc"}}}}
            }
            for method in ["post", "put", "patch", "delete"]
        }
        target_input["openapi"]["x-asoc-operation-sequence"] = [
            {"method": "GET", "path": "/private"},
            *[
                {"method": method, "path": "/workflow"}
                for method in ["POST", "PUT", "PATCH", "DELETE"]
            ],
        ]
    if tls:
        del target_input["openapi"]
        target_input["postman"] = {
            "info": {
                "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
            },
            "item": [{"request": "{{base}}/private"}, {"request": "{{base}}/api/me"}],
        }
        target_input["environment"] = {"values": [{"key": "base", "value": selected["origin"]}]}
    target = c.post(prefix + "/targets", target_input, format="json")
    assert target.status_code == 201, target.data
    tid = str(target.data["id"])
    denied = c.post(
        prefix + "/runs",
        {"target_id": tid, "scanner": "nuclei"},
        format="json",
        HTTP_IDEMPOTENCY_KEY="not-approved",
    )
    assert denied.status_code == 400
    approved = a.post(
        prefix + "/targets/" + tid + "/approve",
        {"reason": "Independent approval of isolated local fixture only"},
        format="json",
    )
    assert approved.status_code == 200, approved.data
    evidence = {
        "project_id": project,
        "target_id": tid,
        "deployment_provenance": "unknown",
        "unapproved_run_http": denied.status_code,
        "runs": [],
    }
    modes = (
        [("zap", "scenario"), ("zap", "baseline")]
        if tls
        else [("nuclei", "healthcheck"), ("nuclei", "baseline"), ("zap", "baseline")]
    )
    if active:
        modes = [("zap", "workflow"), ("nikto", "active"), ("nuclei", "active")]
    for scanner, mode in modes:
        key = "acceptance-" + scanner + "-" + mode + "-" + str(int(time.time()))
        extra = {"timeout_seconds": 60} if active and mode == "active" else {}
        if active and scanner == "nuclei":
            from core.dast import config

            groups = config()["networks"][state["network_ref"]]["scanners"]["nuclei"]["active"][
                "group_counts"
            ]
            extra["template_groups"] = [min(groups, key=groups.get)]
        response = c.post(
            prefix + "/runs",
            {"target_id": tid, "scanner": scanner, "mode": mode, **extra},
            format="json",
            HTTP_IDEMPOTENCY_KEY=key,
        )
        assert response.status_code == 201, response.data
        run_id = response.data["id"]
        assert (
            c.post(
                prefix + "/runs",
                {"target_id": tid, "scanner": scanner, "mode": mode, **extra},
                format="json",
                HTTP_IDEMPOTENCY_KEY=key,
            ).data["id"]
            == run_id
        )
        deadline = time.monotonic() + 360
        while time.monotonic() < deadline:
            run = DastRun.objects.get(id=run_id)
            if run.status not in {"queued", "running"}:
                break
            time.sleep(1)
        assert run.status in ({"completed", "partial"} if active else {"completed"}), (
            scanner,
            mode,
            run.status,
            run.diagnostic_code,
        )
        assert run.health["status_code"] == 200 and run.health["auth_verified"] is True
        if mode == "workflow":
            assert [step["method"] for step in run.health["workflow"]] == [
                "GET",
                "POST",
                "PUT",
                "PATCH",
                "DELETE",
            ]
        if mode == "scenario":
            assert run.health["scenario"] == [
                {"path": p, "status": 200} for p in ["/private", "/api/me"]
            ]
        results = run.dastoccurrence_set.select_related("finding")
        if mode == "baseline":
            assert results.count() > 0
        for result in results:
            detail = c.get("/api/v1/findings/" + str(result.finding_id))
            assert detail.status_code == 200 and detail.data["dynamic"]
            assert detail.data["dynamic"][0]["deployment_provenance"] == "unknown"
        evidence["runs"].append(
            {
                "run_id": str(run_id),
                "scanner": scanner,
                "mode": mode,
                "status": run.status,
                "coverage": run.coverage,
                "findings": results.count(),
                "health": run.health,
            }
        )
        print(
            "Actual DAST "
            + scanner
            + " "
            + mode
            + ": "
            + run.status
            + " / "
            + str(results.count())
            + " findings",
            flush=True,
        )
    listing = c.get("/api/v1/projects/" + project + "/findings?source=dast")
    assert listing.status_code == 200 and len(listing.data["results"]) > 0
    assert all(set(f["scanners"]) & {"nuclei", "zap", "nikto"} for f in listing.data["results"])
    evidence["unified_findings"] = len(listing.data["results"])
    if active:
        from infra.dev.configure_dast import private_json

        private_json(ROOT / ".local/evidence/dast-active-control-plane.json", evidence)
        return
    if tls:
        from infra.dev.configure_dast import private_json

        private_json(ROOT / ".local/evidence/dast-tls-control-plane.json", evidence)
        return
    evaluated = c.post(prefix + "/targets/" + tid + "/gate", {}, format="json")
    assert evaluated.status_code == 201, evaluated.data
    assert evaluated.data["status"] == "pass", evaluated.data["reasons"]
    assert evaluated.data["code_merge_authorization"] is False
    from core.dast_gate_models import DastGateEvaluation
    from core.dast_gates import verdict

    gate = DastGateEvaluation.objects.get(id=evaluated.data["id"])
    assert verdict(gate.inputs, gate.policy.document) == (
        gate.status,
        gate.reasons,
        gate.expires_at,
    )
    evidence["gate"] = {
        "id": str(gate.id),
        "status": gate.status,
        "code_merge_authorization": False,
        "historical_replay": True,
    }
    path = ROOT / ".local/evidence/dast-control-plane.json"
    path.write_text(json.dumps(evidence, indent=2))
    path.chmod(0o600)
    print("Actual DAST control plane and unified Findings verified", flush=True)


if __name__ == "__main__":
    main()
