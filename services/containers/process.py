"""Explicit Podman/Docker command compatibility for trusted executor processes.

Only engine argv is translated; commands inside images are never rewritten.
Docker deadlines are enforced by the separate watchdog service.
"""

import json
import os
import subprocess as _subprocess
import time
from pathlib import Path

PIPE = _subprocess.PIPE
DEVNULL = _subprocess.DEVNULL
STDOUT = _subprocess.STDOUT
CalledProcessError = _subprocess.CalledProcessError
TimeoutExpired = _subprocess.TimeoutExpired
SubprocessError = _subprocess.SubprocessError


def engine():
    value = os.environ.get("ASOC_CONTAINER_ENGINE", "podman")
    if value not in {"podman", "docker"}:
        raise ValueError("Unsupported container engine")
    return value


def watchdog_ready():
    path = os.environ.get("DEVARD_WATCHDOG_HEARTBEAT")
    if not path or not 0 <= time.time() - Path(path).stat().st_mtime < 15:
        raise RuntimeError("Docker deadline watchdog is unavailable")


def argv(command):
    command = list(command)
    if not command or command[0] != "podman" or engine() != "docker":
        return command
    args = command[1:]
    if len(args) >= 2 and args[1] == "exists":
        # Podman's existence probe is quiet. Never dump container environment
        # (e.g. Sonar database credentials) through Docker's default inspect.
        field = "Name" if args[0] == "volume" else "Id"
        return ["docker", args[0], "inspect", "--format={{." + field + "}}", *args[2:]]
    if args[:1] == ["unshare"]:
        # Docker files use host UIDs; no subordinate-ID namespace is involved.
        # This path is used only by the trusted root provisioning container.
        if os.geteuid() != 0 or args[1:2] != ["chmod"]:
            raise RuntimeError("Docker cleanup must use matching scanner UID")
        return args[1:]
    if args[:1] not in (["run"], ["create"]):
        return ["docker", *args]
    result = ["docker", args[0]]
    # Stop at the image, including local build IDs;
    # e.g. Semgrep's --timeout must stay an application argument.
    index = 1
    while index < len(args):
        value = args[index]
        if not value.startswith("-"):
            result.extend(args[index:])
            break
        if value in {"--http-proxy=false", "--read-only-tmpfs=false", "--userns=keep-id"}:
            index += 1
            continue
        if value == "--timeout" or value.startswith("--timeout="):
            if value == "--timeout":
                index += 1
                seconds = int(args[index])
            else:
                seconds = int(value.split("=", 1)[1])
            if not 1 <= seconds <= 86400:
                raise ValueError("Invalid container deadline")
            watchdog_ready()
            result += [
                "--label",
                "devard.expires=" + str(time.time() + seconds),
                "--label",
                "devard.executor=" + os.environ.get("DEVARD_EXECUTOR_SCOPE", "legacy"),
            ]
        else:
            # Bind directories are shared by sibling scanner containers, not private
            # SELinux labels. Docker supports z on enforcing SELinux hosts.
            if value.endswith(",Z"):
                value = value[:-1] + "z"
            result.append(value)
            if "=" not in value and value not in {
                "--rm",
                "--init",
                "--detach",
                "-d",
                "--interactive",
                "-i",
                "--tty",
                "-t",
                "--read-only",
                "--privileged",
                "--help",
            }:
                index += 1
                if index >= len(args):
                    raise ValueError("Missing container option value")
                parameter = args[index]
                if parameter.endswith(",Z"):
                    parameter = parameter[:-1] + "z"
                result.append(parameter)
        index += 1
    return result


def run(command, **kwargs):
    original = list(command)
    if (
        engine() == "docker"
        and len(original) >= 3
        and original[0] == "podman"
        and original[2] == "exists"
        and not kwargs.get("capture_output")
    ):
        # A missing optional image is an expected probe result, not an
        # installation error. Preserve explicitly requested output handling.
        kwargs.setdefault("stdout", DEVNULL)
        kwargs.setdefault("stderr", DEVNULL)
    result = _subprocess.run(argv(original), **kwargs)
    if (
        engine() == "docker"
        and original[:2] == ["podman", "ps"]
        and any(x in {"json", "--format=json"} for x in original)
        and result.returncode == 0
    ):
        raw = result.stdout
        rows = (
            json.loads(raw)
            if raw.lstrip().startswith(b"[" if isinstance(raw, bytes) else "[")
            else [json.loads(line) for line in raw.splitlines() if line]
        )
        for row in rows:
            row["Id"] = row.get("ID", row.get("Id"))
            if isinstance(row.get("Labels"), str):
                row["Labels"] = dict(
                    item.split("=", 1) for item in row["Labels"].split(",") if "=" in item
                )
        value = json.dumps(rows)
        result.stdout = value.encode() if isinstance(raw, bytes) else value
    return result


def check_output(command, **kwargs):
    kwargs.pop("check", None)
    return run(command, stdout=PIPE, check=True, **kwargs).stdout


def Popen(command, **kwargs):
    return _subprocess.Popen(argv(command), **kwargs)
