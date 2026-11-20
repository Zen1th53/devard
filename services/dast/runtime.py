"""Rootless Podman DAST runtime; approved single-target internal networks only."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parents[2]
MAX_REPORT = 8 * 1024 * 1024


class BoundaryError(RuntimeError):
    pass


class QuiescentWindow:
    """Drain a full one-second rate window when switching Nuclei processes.

    -rl is enforced inside each engine. A fresh process gets a fresh token bucket,
    so wait a complete window rather than merely 1/RPS before starting/resuming it.
    One active scan per approved network binding is enforced by the control plane.
    """

    def __init__(self):
        self.last_end = None

    def finished(self):
        self.last_end = time.monotonic()

    def wait(self, check=lambda: None):
        if self.last_end is None:
            return
        deadline = self.last_end + 1.0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            check()
            time.sleep(min(0.1, remaining))


def command(args, timeout=15):
    try:
        result = subprocess.run(["podman", *args], capture_output=True, timeout=timeout, check=True)
        if len(result.stdout) > MAX_REPORT:
            raise BoundaryError("runtime_output_limit")
        return result.stdout
    except (subprocess.SubprocessError, OSError):
        raise BoundaryError("runtime_unavailable") from None


def preflight(lease, allowed_names=()):
    if lease.get("scanner") not in {"nuclei", "zap"} or not re.fullmatch(
        r"appsec-dast-[a-zA-Z0-9_-]{1,80}", lease.get("network", "")
    ):
        raise BoundaryError("network_not_approved")
    parsed = urlsplit(lease.get("origin", ""))
    if (
        not (
            (parsed.scheme, parsed.port) == ("http", 8080)
            or (
                (parsed.scheme, parsed.port) == ("https", 8443)
                and lease["scanner"] == "zap"
                and lease["profile"].get("mode") in {"baseline", "healthcheck", "scenario"}
                and isinstance(lease.get("tls_ca_pem"), str)
                and 1 <= len(lease["tls_ca_pem"]) <= 16384
            )
        )
        or parsed.hostname != "appsec-target"
        or parsed.path not in {"", "/"}
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise BoundaryError("unsupported_origin")
    network = json.loads(command(["network", "inspect", lease["network"]]))[0]
    if network.get("internal") is not True:
        raise BoundaryError("network_not_internal")
    target = json.loads(command(["inspect", lease["target_container"]]))[0]
    if target.get("State", {}).get("Running") is not True or target.get("HostConfig", {}).get(
        "PortBindings"
    ):
        raise BoundaryError("target_boundary_changed")
    if set(target.get("NetworkSettings", {}).get("Networks", {})) != {lease["network"]}:
        raise BoundaryError("target_boundary_changed")
    peers = json.loads(
        command(["ps", "--filter", "network=" + lease["network"], "--format", "json"])
    )
    expected = {lease["target_container"], *allowed_names}
    for peer in peers:
        names = peer.get("Names", [])
        if isinstance(names, str):
            names = [names]
        if not names or not set(names) <= expected:
            raise BoundaryError("unexpected_network_peer")
    profile = lease["profile"]
    image = profile.get("image", "")
    if (
        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:/-]*@sha256:[a-f0-9]{64}", image)
        or profile.get("platform") != "linux/arm64"
        or profile.get("license_reviewed") is not True
    ):
        raise BoundaryError("scanner_profile_invalid")
    actual = json.loads(command(["image", "inspect", image]))[0]
    if (
        actual.get("Os") != "linux"
        or actual.get("Architecture") != "arm64"
        or image.split("@")[1]
        not in {actual.get("Digest"), *(v.split("@")[-1] for v in actual.get("RepoDigests", []))}
    ):
        raise BoundaryError("scanner_image_changed")
    rules = (
        ROOT
        / "scanners/adapters"
        / lease["scanner"]
        / ("headers.json" if lease["scanner"] == "nuclei" else "baseline.json")
    )
    if hashlib.sha256(rules.read_bytes()).hexdigest() != profile.get("rules_sha256"):
        raise BoundaryError("scanner_rules_changed")
    if not 1 <= profile.get("max_rps", 0) <= 25:
        raise BoundaryError("invalid_rate_limit")
    auth = lease.get("auth")
    if auth:
        if (
            not isinstance(auth, dict)
            or auth.get("type") not in {"bearer", "cookie", "form"}
            or not isinstance(auth.get("value"), str)
            or not 1 <= len(auth["value"]) <= 4096
            or any(c in auth["value"] for c in "\r\n\x00")
            or not re.fullmatch(r"/[A-Za-z0-9/_-]{1,150}", auth.get("verify_path", ""))
            or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,39}", auth.get("identity_field", ""))
            or not isinstance(auth.get("expected"), str)
            or not 1 <= len(auth["expected"]) <= 100
        ):
            raise BoundaryError("auth_profile_invalid")
    if (
        auth
        and auth["type"] == "form"
        and (
            parsed.scheme != "https"
            or lease["scanner"] != "zap"
            or not re.fullmatch(r"/[a-zA-Z0-9/_-]{1,150}", auth.get("login_path", ""))
            or not isinstance(auth.get("username"), str)
            or not 1 <= len(auth["username"]) <= 254
            or not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", auth.get("cookie_name", ""))
        )
    ):
        raise BoundaryError("auth_profile_invalid")
    return rules


def observe_deployment(lease):
    expected = lease["profile"].get("deployment")
    if expected is None:
        return None
    target = json.loads(command(["inspect", lease["target_container"]]))[0]
    image_id = "sha256:" + target.get("Image", "").removeprefix("sha256:")
    state = target.get("State", {})
    if (
        image_id != expected["image_id"]
        or not state.get("Running")
        or not state.get("StartedAt")
        or not re.fullmatch(r"[a-f0-9]{64}", target.get("Id", ""))
    ):
        raise BoundaryError("deployment_changed")
    image = json.loads(command(["image", "inspect", image_id]))[0]
    labels = image.get("Labels") or image.get("Config", {}).get("Labels") or {}
    if (
        labels.get("org.opencontainers.image.revision") != expected["commit_sha"]
        or labels.get("org.opencontainers.image.source") != expected["repository"]
    ):
        raise BoundaryError("deployment_changed")
    return {**expected, "container_id": target["Id"]}, state["StartedAt"]


def paths(lease):
    from services.dast.openapi_scope import classify

    scope = classify(lease.get("openapi", {}))
    if "path_limit" in scope.skipped:
        raise BoundaryError("url_limit")
    return scope.paths, bool(scope.skipped)


def argv(lease, workspace, name):
    scanner = lease["scanner"]
    result = [
        "run",
        "--name",
        name,
        "--pull=never",
        "--http-proxy=false",
        "--network",
        lease["network"],
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pids-limit=256",
        "--memory=" + ("2048m" if scanner == "zap" else "512m"),
        "--cpus=1",
        "--timeout=280",
        "--tmpfs",
        "/tmp:rw,nosuid,noexec,size=384m",
        "--userns=keep-id",
        "--user",
        f"{os.getuid()}:{os.getgid()}",
        "--env",
        "HOME=/tmp",
        "--workdir",
        "/work",
        "--volume",
        str(workspace) + ":/work:rw,Z",
    ]
    if scanner == "zap":
        return result + [
            "--entrypoint",
            "python3",
            lease["profile"]["image"],
            "/work/zap_wrapper.py",
        ]
    return result + [lease["profile"]["image"], *nuclei_args(lease)]


def nuclei_args(
    lease, template="/work/checks", output="/work/report.jsonl", urls="/work/urls.txt"
):
    return [
        "-l",
        urls,
        "-t",
        template,
        "-config",
        "/work/nuclei.yaml",
        "-jsonl",
        "-o",
        output,
        "-silent",
        "-no-color",
        "-disable-update-check",
        "-no-interactsh",
        "-omit-raw",
        "-omit-template",
        "-retries",
        "0",
        "-timeout",
        "5",
        "-rl",
        str(lease["profile"]["max_rps"]),
        "-c",
        "1",
        "-bulk-size",
        "1",
        "-no-stdin",
    ]


def read_jsonl(path):
    if not path.exists():
        return []
    if path.stat().st_size > MAX_REPORT:
        raise BoundaryError("report_size_limit")
    try:
        return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    except (UnicodeError, ValueError):
        raise BoundaryError("report_invalid") from None


def probe_template(lease):
    request = {
        "method": "GET",
        "path": ["{{BaseURL}}/"],
        "redirects": False,
        "matchers": [{"type": "dsl", "dsl": ["status_code >= 100"]}],
        "extractors": [{"type": "dsl", "dsl": ["status_code"]}],
    }
    templates = [
        {
            "id": "appsec-health-status",
            "info": {"name": "AppSec health status", "author": "appsec", "severity": "info"},
            "http": [request],
        }
    ]
    auth = lease.get("auth")
    if auth:
        templates.append(
            {
                "id": "appsec-auth-identity",
                "info": {
                    "name": "AppSec identity verification",
                    "author": "appsec",
                    "severity": "info",
                },
                "http": [
                    {
                        "method": "GET",
                        "path": ["{{BaseURL}}" + auth["verify_path"]],
                        "redirects": False,
                        "matchers": [{"type": "status", "status": [200]}],
                        "extractors": [{"type": "json", "json": ["." + auth["identity_field"]]}],
                    }
                ],
            }
        )
    return templates


def run_container(lease, workspace, name, check, probe=False, window=None):
    window = window or QuiescentWindow()
    if lease["scanner"] == "nuclei":
        window.wait(check)
    out = workspace / ("probe-output" if probe else "engine-output")
    with out.open("wb") as output:
        process = subprocess.Popen(
            ["podman", *argv(lease, workspace, name)], stdout=output, stderr=subprocess.STDOUT
        )
        deadline = time.monotonic() + 270
        last_auth = time.monotonic()
        try:
            while process.poll() is None:
                check()
                if time.monotonic() > deadline:
                    raise BoundaryError("scanner_timeout")
                if out.stat().st_size > MAX_REPORT:
                    raise BoundaryError("runtime_output_limit")
                if (
                    not probe
                    and lease["scanner"] == "nuclei"
                    and lease.get("auth")
                    and time.monotonic() - last_auth > 10
                ):
                    # Identity probes run in the same isolated scanner namespace;
                    # no extra network peers or tokens in process arguments.
                    command(["kill", "--signal", "STOP", name])
                    window.finished()
                    window.wait(check)
                    command(
                        [
                            "exec",
                            name,
                            "nuclei",
                            *nuclei_args(
                                lease,
                                "/work/auth.yaml",
                                "/work/auth-monitor.jsonl",
                                "/work/probe-urls.txt",
                            ),
                        ],
                        timeout=15,
                    )
                    auth_rows = read_jsonl(workspace / "auth-monitor.jsonl")
                    if not any(
                        r.get("template-id") == "appsec-auth-identity"
                        and r.get("extracted-results") == [lease["auth"]["expected"]]
                        for r in auth_rows
                    ):
                        raise BoundaryError("auth_identity_lost")
                    (workspace / "auth-monitor.jsonl").unlink(missing_ok=True)
                    window.finished()
                    window.wait(check)
                    command(["kill", "--signal", "CONT", name])
                    last_auth = time.monotonic()
                time.sleep(0.25)
            if process.returncode != 0:
                raise BoundaryError("scanner_failed")
            return process.returncode
        finally:
            subprocess.run(
                ["podman", "rm", "--force", name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
            )
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            subprocess.run(
                ["podman", "rm", "--force", name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
            )
            if lease["scanner"] == "nuclei":
                window.finished()


def nuclei_probe(lease, workspace, name, check, window=None):
    window = window or QuiescentWindow()
    window.wait(check)
    probes = workspace / "probes"
    probes.mkdir(exist_ok=True)
    for i, t in enumerate(probe_template(lease)):
        (probes / f"{i}.yaml").write_text(json.dumps(t))
    # A probe uses the same pinned image, only reviewed status/identity templates.
    if lease.get("auth"):
        (workspace / "auth.yaml").write_text(json.dumps(probe_template(lease)[1]))
    probe_lease = {**lease}
    original_argv = argv
    # Directory selection is fixed by trusted runtime, not a scanner-supplied path.
    base = original_argv(probe_lease, workspace, name)
    base[base.index("/work/checks")] = "/work/probes"
    base[base.index("/work/urls.txt")] = "/work/probe-urls.txt"
    out = workspace / "probe-stdout"
    with out.open("wb") as output:
        process = subprocess.Popen(["podman", *base], stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 30
            while process.poll() is None:
                check()
                if time.monotonic() > deadline:
                    raise BoundaryError("healthcheck_timeout")
                time.sleep(0.2)
            if process.returncode != 0:
                raise BoundaryError("healthcheck_failed")
        finally:
            subprocess.run(
                ["podman", "rm", "--force", name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
            )
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
            subprocess.run(
                ["podman", "rm", "--force", name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
            )
    window.finished()
    rows = read_jsonl(workspace / "report.jsonl")
    (workspace / "report.jsonl").unlink(missing_ok=True)
    status = next(
        (
            r.get("extracted-results", [None])[0]
            for r in rows
            if r.get("template-id") == "appsec-health-status"
        ),
        None,
    )
    if not isinstance(status, str) or not status.isdigit():
        raise BoundaryError("healthcheck_no_response")
    if lease.get("auth") and not any(
        r.get("template-id") == "appsec-auth-identity"
        and r.get("extracted-results") == [lease["auth"]["expected"]]
        for r in rows
    ):
        raise BoundaryError("auth_identity_lost")
    return {"status_code": int(status), "auth_verified": bool(lease.get("auth"))}


def normalize(lease, raw):
    parsed = urlsplit(lease["origin"])
    result = []
    for row in raw:
        if lease["scanner"] == "nuclei":
            info = row.get("info", {})
            url = row.get("matched-at", "")
            cwe = info.get("classification", {}).get("cwe-id", [])
            if isinstance(cwe, list):
                cwe = cwe[0] if cwe else ""
            item = {
                "template_id": row.get("template-id", ""),
                "title": info.get("name", ""),
                "severity": info.get("severity", "info"),
                "endpoint": url,
                "method": "GET",
                "cwe": str(cwe).upper(),
                "description": info.get("description", ""),
                "remediation": info.get("remediation", ""),
                "matcher": row.get("matcher-name", "http-header-check"),
            }
        else:
            item = {
                "template_id": "zap-" + str(row.get("pluginId", "")),
                "title": row.get("name", ""),
                "severity": {"informational": "info"}.get(
                    str(row.get("risk", "info")).lower(), str(row.get("risk", "info")).lower()
                ),
                "endpoint": row.get("url", ""),
                "method": row.get("method", "GET"),
                "cwe": "CWE-" + str(row.get("cweid", "")),
                "description": row.get("description", ""),
                "remediation": row.get("solution", ""),
                "matcher": "passive-alert",
            }
        endpoint = urlsplit(item["endpoint"])
        if (
            (endpoint.scheme, endpoint.netloc) != (parsed.scheme, parsed.netloc)
            or endpoint.username
            or endpoint.password
        ):
            raise BoundaryError("out_of_scope_report")
        item["endpoint"] = urlunsplit(
            (endpoint.scheme, endpoint.netloc, endpoint.path or "/", "", "")
        )
        for field in ["template_id", "title", "description", "remediation", "matcher"]:
            value = str(item[field])[:1000]
            secret = (lease.get("auth") or {}).get("value")
            item[field] = value.replace(secret, "[REDACTED]") if secret else value
        if item["severity"] not in {"info", "low", "medium", "high", "critical"}:
            raise BoundaryError("unknown_severity")
        result.append(item)
    if len(result) > 1000:
        raise BoundaryError("finding_limit")
    unique = {}
    for item in result:
        unique.setdefault((item["template_id"], item["method"], item["endpoint"]), item)
    return list(unique.values())


def scan(lease, check=lambda: None):
    rules = preflight(lease)
    deployment = observe_deployment(lease)
    window = QuiescentWindow()
    urls, partial = paths(lease)
    if lease["profile"].get("mode") == "scenario":
        from services.dast.openapi_scope import scenario_paths

        urls = scenario_paths(lease.get("openapi", {}))
        if (
            not urls
            or len(urls) > 100
            or lease["scanner"] != "zap"
            or not lease["origin"].startswith("https://")
        ):
            raise BoundaryError("invalid_scenario")
    name = "appsec-dast-scan-" + str(lease["run_id"]).replace("-", "")
    with tempfile.TemporaryDirectory(prefix="appsec-dast-") as directory:
        workspace = Path(directory)
        workspace.chmod(0o700)
        (workspace / "urls.txt").write_text(
            "\n".join(lease["origin"].rstrip("/") + p for p in urls) + "\n"
        )
        (workspace / "probe-urls.txt").write_text(lease["origin"].rstrip("/") + "\n")
        auth = lease.get("auth")
        headers = []
        if auth and lease["scanner"] == "nuclei":
            headers = [
                ("Authorization: Bearer " if auth["type"] == "bearer" else "Cookie: ")
                + auth["value"]
            ]
        (workspace / "nuclei.yaml").write_text(json.dumps({"header": headers}))
        (workspace / "nuclei.yaml").chmod(0o600)
        if lease["scanner"] == "zap":
            shutil.copyfile(ROOT / "services/dast/zap_wrapper.py", workspace / "zap_wrapper.py")
            (workspace / "config.json").write_text(
                json.dumps(
                    {
                        "origin": lease["origin"],
                        "paths": urls,
                        "tls_ca_pem": lease.get("tls_ca_pem"),
                        "max_rps": lease["profile"]["max_rps"],
                        "auth": auth,
                        "mode": lease["profile"].get("mode", "baseline"),
                    }
                )
            )
            (workspace / "config.json").chmod(0o600)
            run_container(lease, workspace, name, check)
            report = workspace / "report.json"
            if not report.exists() or report.stat().st_size > MAX_REPORT:
                raise BoundaryError("report_missing")
            payload = json.loads(report.read_text())
            health = payload["health"]
            raw = payload["alerts"]
            if "scenario" in health:
                partial |= any(not 200 <= step["status"] < 300 for step in health["scenario"])
        else:
            health = nuclei_probe(lease, workspace, name + "-before", check, window=window)
            if lease["profile"].get("mode") == "healthcheck":
                raw = []
            else:
                checks = workspace / "checks"
                checks.mkdir()
                for index, template in enumerate(json.loads(rules.read_bytes())):
                    (checks / f"{index}.yaml").write_text(json.dumps(template))
                run_container(lease, workspace, name, check, window=window)
                raw = read_jsonl(workspace / "report.jsonl")
                nuclei_probe(lease, workspace, name + "-after", check, window=window)
        check()
        if deployment is not None:
            if observe_deployment(lease) != deployment:
                raise BoundaryError("deployment_changed")
            health["deployment"] = deployment[0]
        results = normalize(lease, raw)
        healthcheck = lease["profile"].get("mode") == "healthcheck"
        return {
            "status": "partial" if partial and not healthcheck else "completed",
            "diagnostic_code": "healthcheck_ok"
            if healthcheck
            else "scenario_partial"
            if partial and lease["profile"].get("mode") == "scenario"
            else "baseline_get_only"
            if partial
            else "",
            "results": results,
            "report_sha256": hashlib.sha256(
                json.dumps(results, sort_keys=True).encode()
            ).hexdigest(),
            "health": health,
        }
