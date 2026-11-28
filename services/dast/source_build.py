"""Deterministic, networkless application builds from immutable source archives."""

import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path, PurePosixPath

PIN = re.compile(r"(?:[A-Za-z0-9][A-Za-z0-9._:/-]*@)?sha256:[a-f0-9]{64}")
STACKS = {"auto", "python", "node", "go", "dotnet", "static", "custom"}
MAX_ARCHIVE = 250 * 1024 * 1024


def digest(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def relative(value):
    return (
        isinstance(value, str)
        and len(value) <= 200
        and not any(c in value for c in "\\\x00\r\n")
        and not re.match(r"^[A-Za-z]:", value)
        and not any(ord(c) < 32 or ord(c) == 127 for c in value)
        and not PurePosixPath(value).is_absolute()
        and ".." not in PurePosixPath(value).parts
    )


def validate_profiles(profiles):
    if not isinstance(profiles, list) or len(profiles) > 30:
        raise ValueError("build_profile_invalid")
    result = []
    for item in profiles:
        if not isinstance(item, dict) or set(item) - {
            "id",
            "name",
            "stack",
            "base_image",
            "build_argv",
            "start_argv",
            "workdir",
            "timeout_seconds",
        }:
            raise ValueError("build_profile_invalid")
        if (
            not isinstance(item.get("id"), str)
            or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", item["id"])
            or not isinstance(item.get("stack"), str)
            or item["stack"] not in STACKS
            or not isinstance(item.get("base_image"), str)
            or not PIN.fullmatch(item["base_image"])
            or (
                "name" in item
                and (not isinstance(item["name"], str) or not 1 <= len(item["name"]) <= 200)
            )
        ):
            raise ValueError("build_profile_invalid")
        if (
            not relative(item.get("workdir", "."))
            or type(item.get("timeout_seconds", 300)) is not int
            or not 30 <= item.get("timeout_seconds", 300) <= 900
        ):
            raise ValueError("build_profile_invalid")
        for key in ["build_argv", "start_argv"]:
            if key in item and (
                not isinstance(item[key], list)
                or not 1 <= len(item[key]) <= 64
                or any(
                    not isinstance(v, str) or not v or len(v) > 2000 or "\x00" in v
                    for v in item[key]
                )
            ):
                raise ValueError("build_profile_invalid")
        if item["stack"] == "custom" and not item.get("start_argv"):
            raise ValueError("build_profile_invalid")
        normalized = {
            **item,
            "workdir": item.get("workdir", "."),
            "timeout_seconds": item.get("timeout_seconds", 300),
        }
        if any(p["id"] == item["id"] for p in result):
            raise ValueError("build_profile_invalid")
        result.append(normalized)
    return result


def unpack(archive, destination, expected):
    if (
        archive.stat().st_size > MAX_ARCHIVE
        or hashlib.sha256(archive.read_bytes()).hexdigest() != expected
    ):
        raise ValueError("source_digest_mismatch")
    with zipfile.ZipFile(archive) as bundle:
        entries = bundle.infolist()
        if len(entries) > 100000 or sum(v.file_size for v in entries) > 1024 * 1024 * 1024:
            raise ValueError("source_archive_invalid")
        seen = set()
        for entry in entries:
            name = entry.filename
            mode = entry.external_attr >> 16
            if (
                not relative(name)
                or name.startswith("/")
                or len(PurePosixPath(name).parts) > 32
                or name in seen
                or entry.flag_bits & 1
                or stat.S_IFMT(mode) not in {0, stat.S_IFREG, stat.S_IFDIR}
                or entry.file_size > max(1024 * 1024, entry.compress_size * 100)
            ):
                raise ValueError("source_archive_invalid")
            seen.add(name)
            target = destination / name
            if entry.is_dir():
                target.mkdir(parents=True, exist_ok=True, mode=0o755)
            else:
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
                with bundle.open(entry) as source, target.open("xb") as output:
                    while block := source.read(65536):
                        output.write(block)
                target.chmod(0o644)


def recipe(profile, source, port):
    directory = source / profile["workdir"]
    if not directory.is_dir():
        raise ValueError("build_workdir_missing")
    candidates = []
    if any((directory / name).is_file() for name in ["app.py", "server.py"]):
        candidates.append("python")
    if (directory / "package.json").is_file():
        candidates.append("node")
    if (directory / "go.mod").is_file():
        candidates.append("go")
    projects = sorted([*directory.glob("*.csproj"), *directory.glob("*.vbproj")])
    if projects:
        candidates.append("dotnet")
    if (directory / "index.html").is_file():
        candidates.append("static")
    stack = profile["stack"]
    if stack == "auto":
        if len(candidates) != 1:
            raise ValueError("build_stack_ambiguous" if candidates else "build_stack_unsupported")
        stack = candidates[0]
    build = None
    if stack == "python":
        entry = next(
            (name for name in ["app.py", "server.py"] if (directory / name).is_file()), None
        )
        if not entry and not profile.get("start_argv"):
            raise ValueError("build_stack_unsupported")
        if (directory / "requirements.txt").is_file():
            build = [
                "python3",
                "-m",
                "pip",
                "install",
                "--no-index",
                "--find-links=wheels",
                "--target=.asoc-packages",
                "-r",
                "requirements.txt",
            ]
        start = ["python3", entry or "app.py"]
    elif stack == "node":
        if (directory / "package-lock.json").is_file():
            build = ["npm", "ci", "--offline", "--no-audit", "--no-fund"]
        start = ["npm", "start", "--offline"]
    elif stack == "go":
        build = ["go", "build", "-mod=vendor", "-o", ".asoc-app", "."]
        start = ["./.asoc-app"]
    elif stack == "dotnet":
        if len(projects) != 1 and not profile.get("start_argv"):
            raise ValueError("build_stack_ambiguous")
        build = ["dotnet", "publish", "--no-restore", "-c", "Release", "-o", ".asoc-publish"]
        start = ["dotnet", ".asoc-publish/" + (projects[0].stem if projects else "App") + ".dll"]
    elif stack == "static":
        start = ["python3", "-m", "http.server", str(port), "--bind", "0.0.0.0"]
    else:
        start = profile["start_argv"]
    return stack, profile.get("build_argv", build), profile.get("start_argv", start)


def isolated_build(args, timeout, log, check):
    from . import runtime

    with log.open("wb") as output:
        process = subprocess.Popen(
            runtime.engine_args(args), stdout=output, stderr=output, start_new_session=True
        )
        deadline = time.monotonic() + timeout
        try:
            while process.poll() is None:
                check()
                if time.monotonic() >= deadline or log.stat().st_size > 20 * 1024 * 1024:
                    raise ValueError("source_build_failed")
                time.sleep(0.5)
            if process.returncode:
                raise ValueError("source_build_failed")
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=5)


def build(lease, download, check=lambda: None):
    from . import runtime
    from .environments import require_image

    source = lease["source"]
    profile = validate_profiles([lease["build_profile"]])[0]
    require_image(profile["base_image"])
    with tempfile.TemporaryDirectory(prefix="asoc-source-build-") as directory:
        root = Path(directory)
        archive = root / "source.zip"
        download(source["input_path"], archive)
        context = root / "context"
        tree = context / "source"
        tree.mkdir(parents=True)
        try:
            unpack(archive, tree, source["archive_sha256"])
        except (zipfile.BadZipFile, RuntimeError, OSError):
            raise ValueError("source_archive_invalid") from None
        stack, build_argv, start_argv = recipe(
            profile, tree, lease["configuration"]["application"]["port"]
        )
        labels = {
            "org.opencontainers.image.source": source.get("repository", ""),
            "org.opencontainers.image.revision": source.get("commit_sha", ""),
            "appsec.source.archive_sha256": source["archive_sha256"],
            "appsec.build.profile_sha256": digest(profile),
        }
        lines = [
            "FROM " + profile["base_image"],
            "USER 0",
            "WORKDIR /app",
            "COPY --chown=65534:65534 source/ /app/",
            "ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1 GOCACHE=/tmp/go-cache DOTNET_CLI_HOME=/tmp/dotnet-home",
            "ENV PYTHONPATH=" + json.dumps("/app/" + profile["workdir"] + "/.asoc-packages"),
            "ENV PORT=" + str(lease["configuration"]["application"]["port"]),
            "ENV ASPNETCORE_URLS=http://0.0.0.0:"
            + str(lease["configuration"]["application"]["port"]),
            "USER 65534:65534",
            "WORKDIR " + json.dumps("/app/" + profile["workdir"]),
        ]
        lines += ["LABEL " + key + "=" + json.dumps(value) for key, value in labels.items()]
        if build_argv:
            lines.append("RUN " + json.dumps(build_argv))
        lines.append("ENTRYPOINT " + json.dumps(start_argv))
        dockerfile = "\n".join(lines) + "\n"
        (context / "Dockerfile").write_text(dockerfile)
        check()
        iid = root / "image.id"
        try:
            isolated_build(
                [
                    "build",
                    "--pull=false"
                    if os.environ.get("ASOC_CONTAINER_ENGINE") == "docker"
                    else "--pull=never",
                    "--network=none",
                    "--no-cache",
                    "--memory=1024m",
                    "--cpu-period=100000",
                    "--cpu-quota=100000",
                    *(
                        ["--cap-drop=ALL", "--ulimit=nproc=256:256"]
                        if os.environ.get("ASOC_CONTAINER_ENGINE", "podman") == "podman"
                        else []
                    ),
                    "--force-rm",
                    "--iidfile",
                    str(iid),
                    str(context),
                ],
                timeout=profile["timeout_seconds"],
                log=root / "build.log",
                check=check,
            )
        except runtime.BoundaryError:
            raise ValueError("source_build_failed") from None
        check()
        image_id = "sha256:" + iid.read_text().strip().removeprefix("sha256:")
        require_image(image_id)
        return {
            "status": "built",
            "snapshot_id": source["snapshot_id"],
            "archive_sha256": source["archive_sha256"],
            "commit_sha": source.get("commit_sha", ""),
            "repository": source.get("repository", ""),
            "profile_id": profile["id"],
            "profile_sha256": digest(profile),
            "stack": stack,
            "image_id": image_id,
            "dockerfile_sha256": hashlib.sha256(dockerfile.encode()).hexdigest(),
        }
