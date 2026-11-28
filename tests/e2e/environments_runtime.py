"""Real project environment onboarding and scan admission on the local Linux worker."""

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


def main():
    os.chdir(ROOT)
    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    os.environ["DJANGO_SETTINGS_MODULE"] = "config.settings"
    import django

    django.setup()
    from core.dast_models import DastRun
    from core.environment_models import EnvironmentOperation
    from core.runner_models import RunnerIdentity
    from django.contrib.auth import get_user_model
    from rest_framework.test import APIClient

    fixture = json.loads((ROOT / ".local/environment-fixture-state.json").read_text())
    state = json.loads((ROOT / ".local/dast-state.json").read_text())
    project = state["project_id"]
    config = json.loads((ROOT / ".local/dast.json").read_text())
    binding = config["networks"][state["network_ref"]]
    admin = APIClient()
    admin.force_authenticate(get_user_model().objects.get(username="appsec-admin"))
    reviewer = APIClient()
    reviewer.force_authenticate(get_user_model().objects.get(username="merge-security-approver"))
    runner = RunnerIdentity.objects.get(
        project_id=project, name="local-dast-active-worker", revoked_at__isnull=True
    )
    prefix = f"/api/v1/projects/{project}/environments"
    dast = f"/api/v1/projects/{project}/dast"
    evidence = {"real_registered_worker": True, "project_id": project, "environments": []}
    output = ROOT / ".local/evidence/project-environments.json"
    tls = "--tls-only" in sys.argv or "--untrusted-tls" in sys.argv
    untrusted = "--untrusted-tls" in sys.argv
    modes = ["existing"] if "--existing-only" in sys.argv or tls else ["local_docker", "existing"]
    if ("--existing-only" in sys.argv or tls) and output.exists():
        evidence = json.loads(output.read_text())
    postman = "--postman" in sys.argv
    source_build = "--source-build" in sys.argv or postman
    attest = "--attestation" in sys.argv
    if source_build:
        modes = ["local_docker"]
        import io
        import zipfile

        from core.services import upload_snapshot
        from django.core.files.uploadedfile import SimpleUploadedFile

        blob = io.BytesIO()
        with zipfile.ZipFile(blob, "w") as archive:
            archive.writestr(
                "app.py",
                (ROOT / "tests/fixtures/postman/app.py").read_text()
                if postman
                else "from http.server import HTTPServer, SimpleHTTPRequestHandler\nHTTPServer(('0.0.0.0',8080),SimpleHTTPRequestHandler).serve_forever()\n",
            )
        snapshot = upload_snapshot(
            get_user_model().objects.get(username="appsec-admin"),
            project,
            SimpleUploadedFile("environment-app.zip", blob.getvalue()),
        )
    if attest:
        modes = ["existing"]
        tls = True
    if source_build or attest:
        output = ROOT / (
            ".local/evidence/project-environment-source.json"
            if source_build
            else ".local/evidence/project-environment-attestation.json"
        )
    if postman:
        output = ROOT / ".local/evidence/project-postman-runtime.json"
    for mode in modes:
        cfg = {
            "runtime_image": fixture["runtime_image"],
            "scanners": {"zap": copy.deepcopy(binding["scanners"]["zap"])},
            "allowed_modes": ["healthcheck", "baseline", "workflow"],
            "auth_binding_ref": state["network_ref"],
        }
        cfg["allowed_images" if mode == "local_docker" else "allowed_cidrs"] = (
            [fixture["application_image"]] if mode == "local_docker" else fixture["allowed_cidrs"]
        )
        if "--all-baseline" in sys.argv:
            engine = copy.deepcopy(binding["scanners"]["nuclei"]["active"])
            engine.update(
                controlled_baseline=True,
                rules_sha256=hashlib.sha256(
                    (ROOT / "scanners/adapters/nuclei/headers.json").read_bytes()
                ).hexdigest(),
            )
            cfg["scanners"]["nuclei"] = engine
        if tls and not untrusted:
            cfg["tls_ca_pem"] = fixture["tls_ca_pem"]
        if source_build:
            cfg["allowed_images"] = []
            cfg["build_profiles"] = [
                {
                    "id": "offline-python",
                    "name": "Offline Python",
                    "stack": "python",
                    "base_image": fixture["runtime_image"],
                    "start_argv": ["python3", "app.py"],
                }
            ]
        if attest:
            cfg["deployment_probe"] = fixture["deployment_probe"]
        name = (
            "Source build"
            if source_build
            else "Attested external"
            if attest
            else "Local Docker"
            if mode == "local_docker"
            else "Existing gateway"
        ) + " acceptance"
        if tls:
            name += " untrusted TLS" if untrusted else " TLS"
        templates = admin.get(prefix + "/catalog").data["templates"]
        prior = next(
            (
                t
                for t in templates
                if t["name"] == name and all(t["configuration"].get(k) == v for k, v in cfg.items())
            ),
            None,
        )
        if prior:
            template_id = prior["id"]
        else:
            r = admin.post(
                prefix + "/templates",
                {
                    "name": name,
                    "mode": mode,
                    "configuration": cfg,
                    "reason": "Local owned fixture acceptance",
                },
                format="json",
            )
            assert r.status_code == 201, r.data
            template_id = r.data["id"]
        if "--templates-only" in sys.argv:
            continue
        payload = {
            "name": name + " " + str(int(time.time())),
            "origin": "http://appsec-target:8080"
            if mode == "local_docker"
            else fixture["existing_tls_origin"]
            if tls
            else fixture["existing_origin"],
            "runner_id": str(runner.id),
            "template_id": template_id,
            "auth_ref": "",
            "max_rps": 5,
            "allowed_modes": ["healthcheck", "baseline"],
            "openapi": {"openapi": "3.1.0", "paths": {"/": {"get": {}}}},
            "application": {"image": fixture["application_image"], "port": 8080, "health_path": "/"}
            if mode == "local_docker"
            else {},
            **(
                {
                    "ci_enabled": True,
                    "ci_mode": "baseline",
                    "ci_scanners": ["zap"],
                    "deployment": fixture["deployment"],
                }
                if mode == "local_docker"
                else {}
            ),
        }
        if source_build:
            payload["application"] = {
                "source_snapshot_id": str(snapshot.id),
                "build_profile": "offline-python",
                "port": 8080,
                "health_path": "/",
            }
            payload.pop("deployment", None)
            payload["ci_enabled"] = False
        if postman:
            from core.postman import SCHEMAS

            payload.pop("openapi")
            payload["allowed_modes"] = ["healthcheck", "workflow"]
            payload["postman"] = {
                "info": {"schema": sorted(SCHEMAS)[0]},
                "item": [
                    {
                        "name": "Extract id",
                        "request": {"method": "GET", "url": payload["origin"] + "/seed"},
                        "event": [
                            {
                                "listen": "test",
                                "script": {
                                    "exec": ["pm.environment.set('id', pm.response.json().id);"]
                                },
                            }
                        ],
                    },
                    {
                        "name": "Upload bytes",
                        "request": {
                            "method": "POST",
                            "url": payload["origin"] + "/upload?id={{id}}",
                            "body": {"mode": "file", "file": {"x-asoc-base64": "AP8="}},
                        },
                        "event": [
                            {
                                "listen": "test",
                                "script": {
                                    "exec": [
                                        "pm.test('accepted',()=>pm.expect(pm.response.json().accepted).to.equal(true));"
                                    ]
                                },
                            }
                        ],
                    },
                ],
            }
        if attest:
            payload.update(ci_enabled=True, ci_mode="baseline", ci_scanners=["zap"])
        r = admin.post(prefix, payload, format="json")
        assert r.status_code == 201, r.data
        target = r.data["id"]
        print("Created environment " + target + " template " + template_id, flush=True)
        assert r.data["target_id"] == target
        # Provision/check cannot be replaced by immediate self-approval.
        rejected = reviewer.post(
            prefix + "/" + target + "/approve",
            {"revision": 1, "reason": "Not yet verified"},
            format="json",
        )
        assert rejected.status_code == (200 if mode == "existing" else 400), rejected.data
        r = admin.post(prefix + "/" + target + "/operations", {"kind": "provision"}, format="json")
        assert r.status_code == 201, r.data
        deadline = time.monotonic() + 240
        while time.monotonic() < deadline:
            operation = EnvironmentOperation.objects.get(pk=r.data["id"])
            if operation.status not in ["running", "queued"]:
                break
            time.sleep(1)
        if operation.status in ["running", "queued"]:
            admin.post(
                prefix + "/" + target + "/operations/" + str(operation.id) + "/cancel",
                {},
                format="json",
            )
        if untrusted:
            assert operation.status == "failed" and any(
                c["kind"] == "tls" and c["status"] == "failed" for c in operation.checks
            ), operation.checks
            evidence["untrusted_tls"] = {
                "id": target,
                "status": operation.status,
                "checks": operation.checks,
            }
            output.write_text(json.dumps(evidence, indent=2) + "\n")
            print("Untrusted TLS rejected by real gateway probe", flush=True)
            continue
        assert operation.status == "completed", (mode, operation.status, operation.checks)
        detail = admin.get(prefix + "/" + target).data
        assert detail["state"] in {"verified", "ready"} and len(detail["checks"]) == 6, detail
        if mode != "existing":
            r = admin.post(prefix + "/" + target + "/submit", {"revision": 1}, format="json")
            assert r.status_code == 200 and r.data["state"] == "pending", r.data
            r = reviewer.post(
                prefix + "/" + target + "/approve",
                {"revision": 1, "reason": "Independent local fixture acceptance"},
                format="json",
            )
            assert r.status_code == 200 and r.data["state"] == "ready", r.data
        if source_build:
            assert detail["build_evidence"]["snapshot_id"] == str(snapshot.id), detail[
                "build_evidence"
            ]
        if attest:
            proof = admin.post(
                prefix + "/" + target + "/deployment-attestations", {"revision": 1}, format="json"
            )
            assert proof.status_code in (200, 201, 202), proof.data
            deadline = time.monotonic() + 240
            while time.monotonic() < deadline:
                current = admin.get(prefix + "/" + target + "/deployment-attestations").data
                if current.get("current"):
                    break
                time.sleep(1)
            assert current.get("current"), current
        runs = []
        scan_cases = [
            ("zap", m)
            for m in (["healthcheck", "workflow"] if postman else ["healthcheck", "baseline"])
        ]
        if "--all-baseline" in sys.argv:
            scan_cases.append(("nuclei", "baseline"))
        for scanner, scan_mode in scan_cases:
            r = admin.post(
                dast + "/runs",
                {"target_id": target, "scanner": scanner, "mode": scan_mode},
                format="json",
                HTTP_IDEMPOTENCY_KEY="env-e2e-" + str(uuid.uuid4()),
            )
            assert r.status_code == 201, r.data
            deadline = time.monotonic() + 240
            while time.monotonic() < deadline:
                run = DastRun.objects.get(pk=r.data["id"])
                if run.status not in ["running", "queued"]:
                    break
                time.sleep(1)
            if run.status in ["running", "queued"]:
                admin.post(dast + "/runs/" + str(run.id) + "/cancel", {}, format="json")
            assert run.status == "completed", (
                mode,
                scan_mode,
                run.status,
                run.diagnostic_code,
                run.health,
            )
            assert run.runner_id == runner.id and run.health["status_code"] == 200
            if mode == "local_docker" and not source_build:
                assert run.health["deployment"]["commit_sha"] == fixture["deployment"]["commit_sha"]
                assert run.health["deployment"]["image_id"] == fixture["deployment"]["image_id"]
            runs.append(
                {
                    "id": str(run.id),
                    "scanner": scanner,
                    "mode": scan_mode,
                    "status": run.status,
                    "health": run.health,
                }
            )
        evidence["environments"].append(
            {
                "id": target,
                "mode": mode,
                "origin": payload["origin"],
                "checks": detail["checks"],
                "runs": runs,
            }
        )
        output.write_text(json.dumps(evidence, indent=2) + "\n")
        output.chmod(0o600)
        print(mode + " provisioning, checks, approval and selected scanner runs passed", flush=True)
    print(
        "Environment templates prepared"
        if "--templates-only" in sys.argv
        else "Project environments real acceptance passed",
        flush=True,
    )


if __name__ == "__main__":
    main()
