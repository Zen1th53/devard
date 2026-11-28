"""Provision and verify project environments on the selected registered runner."""

import hashlib
import json
import os
import re
import shutil
import time
import uuid
from pathlib import Path

from . import runtime
from .network_gateway import origin_parts

PIN = re.compile(r"(?:[A-Za-z0-9][A-Za-z0-9._:/-]*@)?sha256:[a-f0-9]{64}")


def names(target_id):
    identifier = uuid.UUID(target_id).hex
    return (
        "appsec-dast-env-" + identifier,
        "appsec-env-" + identifier,
        "appsec-env-egress-" + identifier,
    )


def private_json(path, value):
    path.write_text(json.dumps(value))
    path.chmod(0o600)


def inspect(kind, name):
    return json.loads(runtime.command(([kind, "inspect", name] if kind else ["inspect", name])))[0]


def require_image(image):
    if not isinstance(image, str) or not PIN.fullmatch(image):
        raise ValueError("configuration_invalid")
    actual = inspect("image", image)
    digest = image.split("@")[-1]
    observed = {
        "sha256:" + actual.get("Id", "").removeprefix("sha256:"),
        actual.get("Digest", ""),
        *(v.split("@")[-1] for v in actual.get("RepoDigests", [])),
    }
    if digest not in observed or actual.get("Os") != "linux":
        raise ValueError("image_unavailable")
    return actual


def create_network(name, target_id, internal):
    try:
        existing = inspect("network", name)
    except runtime.BoundaryError:
        runtime.command(
            [
                "network",
                "create",
                *(["--internal"] if internal else []),
                "--label",
                "appsec.environment=" + target_id,
                name,
            ]
        )
        existing = inspect("network", name)
    labels = existing.get("labels") or existing.get("Labels") or {}
    if existing.get("internal") is not internal or labels.get("appsec.environment") != target_id:
        raise ValueError("network_boundary_changed")


def verify_container(name, target_id, networks, image):
    existing = inspect("", name)
    labels = existing.get("Config", {}).get("Labels") or {}
    if (
        labels.get("appsec.environment") != target_id
        or set(existing.get("NetworkSettings", {}).get("Networks", {})) != networks
        or existing.get("HostConfig", {}).get("PortBindings")
    ):
        raise ValueError("network_boundary_changed")
    actual_image = require_image(image)
    if existing.get("Image", "").removeprefix("sha256:") != actual_image.get("Id", "").removeprefix(
        "sha256:"
    ):
        raise ValueError("network_boundary_changed")
    if not existing.get("State", {}).get("Running"):
        raise ValueError("application_unreachable")


def provision(lease, check=lambda: None):
    template = lease["template"]
    configuration = lease["configuration"]
    target_id = str(uuid.UUID(lease["target_id"]))
    network, container, egress = names(target_id)
    mode = template["mode"]
    origin_parts(lease["origin"])
    root = Path(
        os.environ.get(
            "ASOC_ENVIRONMENT_ROOT", str(Path.home() / ".local/share/appsec/environments")
        )
    )
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    workspace = root / uuid.UUID(target_id).hex
    workspace.mkdir(exist_ok=True, mode=0o700)
    create_network(network, target_id, True)
    check()
    binding = {"network": network, "target_container": container, "connection": {"mode": mode}}
    if mode == "local_docker":
        application = configuration["application"]
        image = application["image"]
        if image not in template.get("allowed_images", []) and image != lease.get(
            "build_evidence", {}
        ).get("image_id"):
            raise ValueError("configuration_invalid")
        require_image(image)
        host, port = origin_parts(lease["origin"])
        if host != "appsec-target" or port != application["port"]:
            raise ValueError("configuration_invalid")
        networks = {network}
        args = []
    elif mode == "existing":
        image = template["runtime_image"]
        require_image(image)
        create_network(egress, target_id, False)
        networks = {network, egress}
        binding.update(gateway_egress_network=egress)
        binding["connection"].update(
            gateway_host="appsec-target", gateway_port=8080, allowed_cidrs=template["allowed_cidrs"]
        )
        shutil.copyfile(
            Path(__file__).with_name("network_gateway.py"), workspace / "network_gateway.py"
        )
        private_json(
            workspace / "config.json",
            {"origin": lease["origin"], "allowed_cidrs": template["allowed_cidrs"]},
        )
        args = ["--volume", str(workspace) + ":/gateway:ro,Z", "--entrypoint", "python3"]
    else:
        raise ValueError("configuration_invalid")
    try:
        current = inspect("", container)
    except runtime.BoundaryError:
        current = None
    if current:
        labels = current.get("Config", {}).get("Labels") or {}
        if labels.get("appsec.environment") != target_id:
            raise ValueError("network_boundary_changed")
        if labels.get("appsec.revision") != str(lease["revision"]):
            check()
            runtime.command(["rm", "--force", container])
            current = None
    if current is None:
        runtime.command(
            [
                "run",
                "-d",
                "--name",
                container,
                "--pull=never",
                "--network",
                network,
                "--network-alias",
                "appsec-target",
                "--label",
                "appsec.environment=" + target_id,
                "--label",
                "appsec.revision=" + str(lease["revision"]),
                "--label",
                "appsec.policy="
                + hashlib.sha256(
                    json.dumps(
                        {
                            "origin": lease["origin"],
                            "allowed_cidrs": template.get("allowed_cidrs", []),
                        },
                        sort_keys=True,
                    ).encode()
                ).hexdigest(),
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--pids-limit=256",
                "--memory=1024m",
                "--cpus=1",
                "--tmpfs",
                "/tmp:rw,nosuid,size=128m",
                *args,
                image,
                *(["/gateway/network_gateway.py"] if mode == "existing" else []),
            ],
            timeout=30,
        )
        if mode == "existing":
            runtime.command(["network", "connect", egress, container])
    # Each gateway CONNECT resolves the destination after its egress network is attached.
    verify_container(container, target_id, networks, image)
    return binding, workspace


def complete_checks(checks):
    order = ["network", "dns", "application", "tls", "auth", "scanners"]
    observed = {item["kind"]: item for item in checks}
    return [
        observed.get(kind, {"kind": kind, "status": "skipped", "code": "not_run"}) for kind in order
    ]


def execute(lease, check=lambda: None, download=None):
    checks = []
    if lease.get("source"):
        from .source_build import build, digest

        try:
            evidence = lease.get("build_evidence", {})
            if (
                evidence.get("archive_sha256") != lease["source"]["archive_sha256"]
                or evidence.get("snapshot_id") != lease["source"]["snapshot_id"]
                or evidence.get("profile_sha256") != digest(lease["build_profile"])
            ):
                if download is None:
                    raise ValueError("source_build_failed")
                evidence = build(lease, download, check)
            require_image(evidence["image_id"])
            lease = {
                **lease,
                "build_evidence": evidence,
                "configuration": {
                    **lease["configuration"],
                    "application": {
                        **lease["configuration"]["application"],
                        "image": evidence["image_id"],
                    },
                },
            }
        except (ValueError, KeyError, OSError, runtime.BoundaryError) as error:
            codes = {
                "source_digest_mismatch",
                "source_archive_invalid",
                "build_profile_invalid",
                "build_workdir_missing",
                "build_stack_ambiguous",
                "build_stack_unsupported",
                "source_build_failed",
            }
            return {
                "status": "failed",
                "checks": complete_checks(
                    [
                        {
                            "kind": "network",
                            "status": "failed",
                            "code": str(error) if str(error) in codes else "source_build_failed",
                        }
                    ]
                ),
            }
    binding = None
    try:
        binding, workspace = provision(lease, check)
        checks.append({"kind": "network", "status": "passed", "code": "network_ready"})
    except (ValueError, KeyError, TypeError, OSError, runtime.BoundaryError) as error:
        code = (
            str(error)
            if str(error)
            in {
                "image_unavailable",
                "configuration_invalid",
                "network_boundary_changed",
                "application_unreachable",
            }
            else "network_provision_failed"
        )
        return {
            "status": "failed",
            "checks": complete_checks([{"kind": "network", "status": "failed", "code": code}]),
        }
    profiles = lease["template"].get("scanners", {})
    try:
        if not profiles:
            raise ValueError()
        checked_profiles = 0
        for scanner, profile in profiles.items():
            profile = {
                **profile,
                "max_rps": lease["max_rps"],
                "mode": profile.get("mode", "baseline"),
            }
            if (
                scanner != "zap"
                and (
                    binding["connection"]["mode"] == "existing"
                    or lease["origin"].startswith("https:")
                )
                and profile["mode"] != "active"
                and not (scanner == "nuclei" and profile.get("controlled_baseline") is True)
            ):
                continue
            runtime.preflight(
                {
                    **binding,
                    "origin": lease["origin"],
                    "environment_revision": lease["revision"],
                    "runtime_image": lease["template"]["runtime_image"],
                    "application_image": lease["configuration"].get("application", {}).get("image"),
                    "scanner": scanner,
                    "profile": profile,
                    "tls_ca_pem": lease["template"].get("tls_ca_pem"),
                }
            )
            checked_profiles += 1
        if not checked_profiles:
            raise ValueError()
        checks.append({"kind": "scanners", "status": "passed", "code": "scanners_ready"})
    except (ValueError, KeyError, OSError, runtime.BoundaryError):
        checks.append({"kind": "scanners", "status": "failed", "code": "scanner_unavailable"})
    try:
        image = lease["template"]["runtime_image"]
        require_image(image)
        probe_dir = workspace / "probe"
        probe_dir.mkdir(exist_ok=True, mode=0o700)
        for filename in [
            "environment_probe.py",
            "zap_wrapper.py",
            "target_scope.py",
            "workflow.py",
            "request_bodies.py",
            "postman_scripts.py",
            "auth_workflow.py",
            "network_gateway.py",
            "operations.py",
        ]:
            shutil.copyfile(Path(__file__).with_name(filename), probe_dir / filename)
        from .script_runtime import stage

        stage(probe_dir)
        private_json(
            probe_dir / "config.json",
            {
                "origin": lease["origin"],
                "connection": binding["connection"],
                "target_scope": lease.get("openapi", {}).get("x-devard-target-scope"),
                "mode": "healthcheck",
                "paths": ["/"],
                "max_rps": lease["max_rps"],
                "auth": lease.get("auth"),
                "tls_ca_pem": lease["template"].get("tls_ca_pem"),
                "health_path": lease.get("configuration", {})
                .get("application", {})
                .get("health_path", "/"),
            },
        )
        gateway_dns = None
        if binding["connection"]["mode"] == "existing":
            gateway_dns = json.loads(
                runtime.command(
                    [
                        "exec",
                        binding["target_container"],
                        "python3",
                        "/gateway/network_gateway.py",
                        "--probe",
                    ]
                )
            )
        # A short startup wait is bounded and checks cancellation between attempts.
        probe_name = "appsec-env-check-" + uuid.UUID(lease["target_id"]).hex
        for attempt in range(5):
            check()
            output = runtime.command(
                [
                    "run",
                    "--rm",
                    "--name",
                    probe_name,
                    "--pull=never",
                    "--network",
                    binding["network"],
                    "--read-only",
                    "--cap-drop=ALL",
                    "--security-opt=no-new-privileges",
                    "--pids-limit=64",
                    "--memory=256m",
                    "--cpus=1",
                    "--volume",
                    str(probe_dir) + ":/work:ro,Z",
                    "--entrypoint",
                    "python3",
                    image,
                    "/work/environment_probe.py",
                ],
                timeout=130,
            )
            result = json.loads(output)
            if not any(c["status"] == "failed" for c in result) or attempt == 4:
                if gateway_dns:
                    result = [gateway_dns if c["kind"] == "dns" else c for c in result]
                checks.extend(result)
                break
            time.sleep(1)
    except (ValueError, KeyError, OSError, runtime.BoundaryError):
        checks.append(
            {"kind": "application", "status": "failed", "code": "application_unreachable"}
        )
    finally:
        if "probe_name" in locals():
            try:
                runtime.command(["rm", "--force", probe_name])
            except runtime.BoundaryError:
                pass
        if "probe_dir" in locals():
            shutil.rmtree(probe_dir, ignore_errors=True)
    required = {"network", "dns", "application", "tls", "auth", "scanners"}
    complete = required <= {v["kind"] for v in checks} and not any(
        v["status"] == "failed" for v in checks
    )
    deployment = None
    if complete and lease.get("kind") == "attest_deployment":
        try:
            from .deployment_probe import observe

            deployment = observe(
                {
                    **lease,
                    **binding,
                    "runtime_image": lease["template"]["runtime_image"],
                    "tls_ca_pem": lease["template"].get("tls_ca_pem"),
                    "deployment_probe": lease["template"]["deployment_probe"],
                },
                check,
                lease["attestation_challenge"],
            )
        except (ValueError, KeyError, OSError, runtime.BoundaryError):
            complete = False
            checks.append(
                {"kind": "application", "status": "failed", "code": "deployment_probe_failed"}
            )
    return {
        **({"build_evidence": lease["build_evidence"]} if lease.get("build_evidence") else {}),
        **({"deployment": deployment} if deployment else {}),
        "status": "completed" if complete else "failed",
        "checks": complete_checks(checks),
        "binding": binding,
    }
