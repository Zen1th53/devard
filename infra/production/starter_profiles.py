"""Prepare immutable starter scanner profiles under the unprivileged runner account."""

import hashlib
import json
import platform
import re
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

IMAGES = {
    "syft": "ghcr.io/anchore/syft@sha256:f0368b2eb2177250966df45efbd34aa6e9809539ebd391e99eb3bed448564ebb",
    "grype": "ghcr.io/anchore/grype@sha256:050af5654b74bf998e89cb3111c471cee8b71da26af7aafe3458180b4772a843",
    "semgrep": "docker.io/semgrep/semgrep@sha256:b68f9b68483955b85042dac7b4533757779625a02dcf91e470da4c2df1b430be",
    "gitleaks": "ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f",
}
ROOT = Path(__file__).resolve().parents[2]


def prepare(destination):
    from services.runner.runtime import preflight

    architecture = {"aarch64": "arm64", "x86_64": "amd64"}.get(platform.machine())
    if not architecture:
        raise ValueError("Starter runner supports Linux amd64/arm64")
    profiles = {}
    for scanner, image in IMAGES.items():
        if subprocess.run(["podman", "image", "exists", image]).returncode:
            subprocess.run(["podman", "pull", image], check=True, timeout=900)
        rules = (
            ROOT
            / "scanners/adapters"
            / scanner
            / (
                "config.yaml"
                if scanner in {"syft", "grype"}
                else "rules.yaml"
                if scanner == "semgrep"
                else "gitleaks.toml"
            )
        )
        profile = {
            "image": image,
            "platform": "linux/" + architecture,
            "license_reviewed": True,
            "rules_sha256": hashlib.sha256(rules.read_bytes()).hexdigest(),
        }
        preflight(profile)
        if scanner in {"syft", "grype"}:
            subprocess.run(
                [
                    "podman",
                    "run",
                    "--rm",
                    "--pull=never",
                    "--network=none",
                    "--read-only",
                    "--cap-drop=ALL",
                    "--security-opt=no-new-privileges",
                    "--user=1000:1000",
                    "--timeout=30",
                    "--memory=128m",
                    "--pids-limit=32",
                    "--entrypoint=/busybox/sh",
                    image,
                    "-c",
                    "test -x /busybox/mv && test -x /busybox/sleep",
                ],
                check=True,
            )
        result = subprocess.run(
            [
                "podman",
                "run",
                "--rm",
                "--pull=never",
                "--timeout=60",
                "--network=none",
                "--http-proxy=false",
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--user=1000:1000",
                "--memory=512m",
                "--pids-limit=64",
                "--cpus=1",
                "--tmpfs=/tmp:rw,size=64m,mode=1777",
                "--env=HOME=/tmp",
                "--env=SEMGREP_ENABLE_VERSION_CHECK=0",
                "--env=SEMGREP_SEND_METRICS=off",
                "--workdir=/tmp",
                "--entrypoint=" + ("/" if scanner in {"syft", "grype"} else "") + scanner,
                image,
                *(
                    ["version", "-o", "json"]
                    if scanner in {"syft", "grype"}
                    else ["--version" if scanner == "semgrep" else "version"]
                ),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        version = (
            json.loads(result.stdout)["version"]
            if scanner in {"syft", "grype"}
            else result.stdout.strip()
        ).removeprefix("v")
        if not re.fullmatch(r"\d+\.\d+\.\d+", version):
            raise ValueError("Unexpected scanner version output")
        profile["scanner_version"] = version
        profiles[scanner] = profile
    prepare_database(profiles["grype"], Path(destination).parent)
    destination = Path(destination)
    destination.write_text(
        json.dumps(
            {
                **profiles["semgrep"],
                "additional_scanners": {s: p for s, p in profiles.items() if s != "semgrep"},
            },
            indent=2,
        )
        + "\n"
    )
    destination.chmod(0o600)
    print("Semgrep, Gitleaks, Syft and Grype profiles passed rootless runtime preflight")


def prepare_database(profile, directory):
    base = [
        "podman",
        "run",
        "--rm",
        "--http-proxy=false",
        "--read-only",
        "--user=1000:1000",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--memory=1024m",
        "--pids-limit=128",
        "--cpus=1",
        "--timeout=600",
        "--tmpfs=/tmp:rw,size=256m,mode=1777",
        "--env=GRYPE_CHECK_FOR_APP_UPDATE=false",
        "--env=GRYPE_DB_CACHE_DIR=/db",
    ]

    def inspect(cache):
        status = json.loads(
            subprocess.check_output(
                [
                    *base,
                    "--network=none",
                    "--volume",
                    str(cache) + ":/db:ro,Z",
                    profile["image"],
                    "db",
                    "status",
                    "-o",
                    "json",
                ],
                stderr=subprocess.DEVNULL,
            )
        )
        if not status.get("valid") or not re.fullmatch(
            r"v6\.\d+\.\d+", str(status.get("schemaVersion"))
        ):
            raise ValueError("Invalid Grype database or unsupported schema")
        built = datetime.fromisoformat(status["built"].replace("Z", "+00:00"))
        if not 0 <= (datetime.now(timezone.utc) - built).total_seconds() < 86400:
            raise ValueError("Grype database is not fresh enough for installation")
        return status

    # Immutable, hash-checked snapshots can be reused within one day. Never mutate
    # a snapshot referenced by historical runs or disable the server freshness gate.
    cache = None
    for existing in sorted(
        directory.glob("grype-db-*"), key=lambda p: p.stat().st_mtime, reverse=True
    )[:5]:
        if not (existing / "6/vulnerability.db").is_file():
            continue
        try:
            status = inspect(existing)
            cache = existing
            break
        except (ValueError, OSError, subprocess.CalledProcessError):
            continue
    if cache is None:
        cache = directory / ("grype-db-" + uuid.uuid4().hex)
        cache.mkdir(mode=0o777)
        cache.chmod(0o777)
        subprocess.run(
            [*base, "--volume", str(cache) + ":/db:rw,Z", profile["image"], "db", "update"],
            check=True,
        )
        subprocess.run(["podman", "unshare", "chmod", "-R", "a+rX", str(cache)], check=True)
        status = inspect(cache)
    with (cache / "6/vulnerability.db").open("rb") as database:
        digest = hashlib.file_digest(database, "sha256").hexdigest()
    profile.update(
        database_sha256=digest,
        database_built_at=status["built"],
        database_schema=status["schemaVersion"],
        database_source=status["from"],
        database_path=str(cache),
    )


def install(state, source):
    """Called by the trusted installer, before any API process starts."""
    from infra.production.configure import private

    bundle = json.loads(Path(source).read_text())
    profiles = {
        "semgrep": {k: v for k, v in bundle.items() if k != "additional_scanners"},
        **{s: bundle["additional_scanners"][s] for s in IMAGES if s != "semgrep"},
    }
    runtime_path = state / "runtime/runtime.json"
    runtime = json.loads(runtime_path.read_text())
    for scanner, profile in profiles.items():
        if profile["image"] != IMAGES[scanner]:
            raise ValueError("Starter image differs from pinned release")
        key = (
            "APPSEC_SCANNER_PROFILE"
            if scanner == "semgrep"
            else "APPSEC_" + scanner.upper() + "_PROFILE"
        )
        target = "/runtime/starter-" + scanner + ".json"
        if runtime.get(key) and runtime[key] != target:
            raise ValueError(
                "Existing scanner profile is operator-managed; use --control-plane-only"
            )
        private(state / "runtime" / ("starter-" + scanner + ".json"), profile)
        runtime[key] = target
    private(runtime_path, runtime)


if __name__ == "__main__":
    prepare(sys.argv[1])
