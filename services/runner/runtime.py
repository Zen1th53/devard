"""Rootless Linux Podman executor. No engine access from the control plane."""

import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import time
import zipfile
from datetime import datetime

from apps.api.core.archive import inspect_zip
from scanners.adapters.semgrep.parser import MAX_REPORT


def command(args, **kwargs):
    return subprocess.run(
        ["podman", *args],
        check=True,
        timeout=30,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        **kwargs,
    ).stdout


def preflight(profile):
    if platform.system() != "Linux" or os.geteuid() == 0:
        raise RuntimeError("Runner requires non-root Linux host")
    info = json.loads(command(["info", "--format", "json"]))
    host = info["host"]
    if not host["security"]["rootless"] or host["cgroupVersion"] != "v2":
        raise RuntimeError("Rootless cgroup v2 runtime required")
    if not host["security"].get("seccompEnabled"):
        raise RuntimeError("Runtime seccomp enforcement required")
    if not {"cpu", "memory", "pids"} <= set(host.get("cgroupControllers", [])):
        raise RuntimeError("Delegated CPU/memory/PID controllers required")
    if b"--timeout" not in command(["run", "--help"]):
        raise RuntimeError("Runtime-enforced timeout unavailable")
    image = json.loads(command(["image", "inspect", profile["image"]]))[0]
    actual = image["Os"] + "/" + image["Architecture"]
    if actual != profile["platform"]:
        raise RuntimeError("Image architecture mismatch")
    if profile["image"].split("@", 1)[1] not in [
        x.split("@")[-1] for x in image.get("RepoDigests", [])
    ]:
        raise RuntimeError("Image digest mismatch")


# Keep the bounded output tmpfs mounted until the runner collects the report.
# No shell, no source execution: only the trusted scanner argv is launched.
COLLECT_WRAPPER = """import json,os,subprocess,sys,time
result=subprocess.run(sys.argv[1:],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
with open('/output/exit-code.tmp','w') as output: json.dump({'exit_code':result.returncode},output)
os.replace('/output/exit-code.tmp','/output/exit-code.json')
time.sleep(1000)
"""


COLLECT_SHELL = """gitleaks "$@" >/dev/null 2>&1; code=$?; printf '{"exit_code":%s}' "$code" > /output/exit-code.tmp; mv /output/exit-code.tmp /output/exit-code.json; sleep 1000"""


def build_argv(job, workspace, owner):
    scanner = job.get("scanner", "semgrep")
    if scanner not in {"semgrep", "gitleaks"}:
        raise RuntimeError("Unsupported scanner")
    rules_name = "rules.toml" if scanner == "gitleaks" else "rules.yaml"
    remaining = int(datetime.fromisoformat(job["hard_deadline"]).timestamp() - time.time())
    if remaining < 1:
        raise RuntimeError("Expired job")
    name = "appsec-" + job["attempt_id"]
    base = [
        "run",
        "--detach",
        "--pull=never",
        "--name",
        name,
        "--label",
        "appsec.owner=" + owner,
        "--label",
        "appsec.attempt=" + job["attempt_id"],
        "--label",
        "appsec.deadline=" + job["hard_deadline"],
        "--timeout",
        str(remaining),
        "--stop-timeout",
        "1",
        "--network=none",
        "--http-proxy=false",
        "--read-only",
        "--read-only-tmpfs=false",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user=1000:1000",
        "--pids-limit=128",
        "--memory=1024m",
        "--memory-swap=1024m",
        "--cpus=1",
        "--log-driver=none",
        "--shm-size=16m",
        "--tmpfs",
        "/tmp:rw,size=256m,mode=1777,noexec,nosuid,nodev",
        "--tmpfs",
        "/output:rw,size=24m,mode=1777,noexec,nosuid,nodev",
        "--volume",
        str(workspace / "input") + ":/input:ro,Z",
        "--volume",
        str(workspace / rules_name) + ":/" + rules_name + ":ro,Z",
        "--workdir=/tmp",
        "--env=HOME=/tmp",
        "--env=SEMGREP_SEND_METRICS=off",
        "--env=SEMGREP_ENABLE_VERSION_CHECK=0",
    ]
    if scanner == "gitleaks":
        return base + [
            "--entrypoint=/bin/sh",
            job["profile"]["image"],
            "-c",
            COLLECT_SHELL,
            "appsec-collector",
            "dir",
            "/input",
            "--config=/rules.toml",
            "--no-banner",
            "--no-color",
            "--log-level=error",
            "--report-format=json",
            "--report-path=/output/report.json",
            "--gitleaks-ignore-path=/dev/null",
            "--ignore-gitleaks-allow",
            "--max-archive-depth=0",
            "--max-decode-depth=0",
            "--max-target-megabytes=0",
            "--timeout=240",
            "--exit-code=10",
        ]
    return base + [
        "--entrypoint=python3",
        job["profile"]["image"],
        "-c",
        COLLECT_WRAPPER,
        "semgrep",
        "scan",
        "--oss-only",
        "--config=/rules.yaml",
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",
        "--jobs=1",
        "--timeout=30",
        "--json",
        "--output=/output/report.json",
        "/input",
    ]


def prepare(archive, workspace):
    manifest = inspect_zip(archive)
    destination = workspace / "input"
    destination.mkdir(mode=0o755)
    import unicodedata

    with zipfile.ZipFile(archive) as source:
        names = {unicodedata.normalize("NFC", item.filename): item for item in source.infolist()}
        for entry in manifest:
            target = destination / entry["path"]
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            with source.open(names[entry["path"]]) as src, target.open("xb") as dst:
                shutil.copyfileobj(src, dst, length=65536)
            target.chmod(0o444)
    return manifest


class Runtime:
    def __init__(self, root, owner):
        self.root = root.resolve()
        self.owner = owner
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)

    def reap(self, startup=False):
        containers = json.loads(
            command(
                ["ps", "--all", "--filter", "label=appsec.owner=" + self.owner, "--format=json"]
            )
        )
        for container in containers:
            labels = container.get("Labels", {})
            deadline = datetime.fromisoformat(labels["appsec.deadline"]).timestamp()
            if startup or deadline <= time.time():
                command(["rm", "--force", container["Id"]])
        if startup:
            for path in self.root.iterdir():
                if path.is_dir() and not path.is_symlink():
                    shutil.rmtree(path)

    def execute(self, job, api):
        workspace = self.root / job["attempt_id"]
        workspace.mkdir(mode=0o755)
        # Parent root must permit UID-mapped scanner to traverse the input bind mount.
        name = "appsec-" + job["attempt_id"]
        try:
            archive = workspace / "source.zip"
            api.download("input", archive, 250 * 1024 * 1024)
            if hashlib.sha256(archive.read_bytes()).hexdigest() != job["archive_sha256"]:
                raise RuntimeError("Input checksum mismatch")
            manifest = prepare(archive, workspace)
            is_secrets = job.get("scanner") == "gitleaks"
            rules = workspace / ("rules.toml" if is_secrets else "rules.yaml")
            api.download("rules", rules, 1024 * 1024)
            if hashlib.sha256(rules.read_bytes()).hexdigest() != job["profile"]["rules_sha256"]:
                raise RuntimeError("Rules checksum mismatch")
            rules.chmod(0o444)
            api.call("heartbeat", {})
            command(build_argv(job, workspace.resolve(), self.owner))
            deadline = datetime.fromisoformat(job["hard_deadline"]).timestamp()
            scanner_exit = None
            while True:
                api.call("heartbeat", {})
                state = json.loads(command(["inspect", name]))[0]["State"]
                if not state["Running"]:
                    return {
                        "outcome": "timed_out" if state["ExitCode"] == -1 else "failed",
                        "exit_code": state["ExitCode"],
                    }
                try:
                    marker = json.loads(
                        command(
                            ["exec", name, "cat", "/output/exit-code.json"]
                            if is_secrets
                            else [
                                "exec",
                                name,
                                "python3",
                                "-c",
                                "from pathlib import Path; print(Path('/output/exit-code.json').read_text())",
                            ]
                        )
                    )
                    scanner_exit = marker["exit_code"]
                    if type(scanner_exit) is not int:
                        raise RuntimeError("Invalid scanner exit code")
                    break
                except subprocess.CalledProcessError:
                    pass  # report is not ready yet
                if time.time() >= deadline:
                    command(["kill", name])
                    return {"outcome": "timed_out", "exit_code": None}
                self.reap()
                time.sleep(2)
            if is_secrets:
                if scanner_exit not in (0, 10):
                    return {"outcome": "failed", "exit_code": scanner_exit}
                from scanners.adapters.gitleaks.parser import redact

                raw = command(["exec", name, "cat", "/output/report.json"])
                key = api.call("redaction-key", {})
                safe = redact(
                    raw,
                    {entry["path"] for entry in manifest},
                    key["key"],
                    key["key_id"],
                    job["profile"]["scanner_version"],
                )
                if bool(json.loads(safe)["findings"]) != (scanner_exit == 10):
                    raise RuntimeError("Scanner exit/report mismatch")
                del raw, key
                api.report(safe)
                return {"outcome": "completed", "exit_code": scanner_exit}
            output = workspace / "report.json"
            try:
                command(["cp", name + ":/output/report.json", str(output)])
                mode = output.lstat()
                if not stat.S_ISREG(mode.st_mode) or mode.st_size > MAX_REPORT:
                    raise RuntimeError("Invalid report file")
                api.report(output.read_bytes())
            except subprocess.CalledProcessError:
                return {"outcome": "failed", "exit_code": scanner_exit}
            return {"outcome": "completed", "exit_code": scanner_exit}
        finally:
            subprocess.run(
                ["podman", "rm", "--force", name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=30,
            )
            shutil.rmtree(workspace, ignore_errors=True)
