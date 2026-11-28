"""Prepare immutable offline OSV databases and activate the built-in IaC scanner."""

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

import requests
from enroll_trivy_runner import ROOT, enroll_worker, private

IMAGES = {
    "osv": (
        "ghcr.io/google/osv-scanner@sha256:bf249317dcf838cf9e47f370cfd4dd4178d875bba14e3ce74d299c5bf1b129a1",
        "2.3.3",
    ),
    "checkov": (
        "docker.io/bridgecrew/checkov@sha256:79e06cc1207eb75566f422ba3cd9eeef8f53dc45cafc1b3f7d1876a976237be6",
        "3.2.531",
    ),
}
DATABASE_URL = "https://osv-vulnerabilities.storage.googleapis.com/"


def prepare_databases(local, guest, lima, env, home):
    sys.path.insert(0, str(ROOT))
    from scanners.adapters.source_full import LOCKFILES, bundle_digest

    archives = {}
    built_at = []
    verification = {}
    for ecosystem in sorted(LOCKFILES):
        directory = local / "ecosystems" / ecosystem
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        archive = directory / "all.zip"
        with requests.get(
            DATABASE_URL + ecosystem + "/all.zip",
            timeout=(15, 120),
            stream=True,
            headers={"Cache-Control": "no-cache"},
            params={"asoc_check": datetime.now(timezone.utc).timestamp()},
        ) as response:
            response.raise_for_status()
            modified = parsedate_to_datetime(response.headers["last-modified"])
            if modified > datetime.now(timezone.utc) + timedelta(minutes=5):
                raise ValueError(f"Future OSV database timestamp for {ecosystem}")
            # OSV may leave an unchanged ecosystem export untouched for days.
            # Verify the current upstream object's content, not an invented build date.
            upstream_md5 = next(
                (
                    part.strip()[4:]
                    for part in response.headers.get("x-goog-hash", "").split(",")
                    if part.strip().startswith("md5=")
                ),
                None,
            )
            cached = (
                archive.exists()
                and upstream_md5
                and base64.b64encode(
                    hashlib.file_digest(archive.open("rb"), "md5").digest()
                ).decode()
                == upstream_md5
            )
            if cached:
                archives[ecosystem] = hashlib.file_digest(archive.open("rb"), "sha256").hexdigest()
                built_at.append(modified)
                verification[ecosystem] = {
                    "sha256": archives[ecosystem],
                    "last_modified": modified.isoformat(),
                    "verified_at": datetime.now(timezone.utc).isoformat(),
                }
                continue
            digest = hashlib.sha256()
            content_md5 = hashlib.md5(usedforsecurity=False)
            with tempfile.NamedTemporaryFile(dir=directory, delete=False) as temp:
                partial = Path(temp.name)
                try:
                    for block in response.iter_content(1024 * 1024):
                        if temp.tell() + len(block) > 768 * 1024 * 1024:
                            raise ValueError(f"Oversized OSV database for {ecosystem}")
                        digest.update(block)
                        content_md5.update(block)
                        temp.write(block)
                    temp.flush()
                    if (
                        upstream_md5
                        and base64.b64encode(content_md5.digest()).decode() != upstream_md5
                    ):
                        raise ValueError(f"OSV download digest mismatch for {ecosystem}")
                    partial.replace(archive)
                finally:
                    partial.unlink(missing_ok=True)
            archives[ecosystem] = digest.hexdigest()
            built_at.append(modified)
            verification[ecosystem] = {
                "sha256": archives[ecosystem],
                "last_modified": modified.isoformat(),
                "verified_at": datetime.now(timezone.utc).isoformat(),
            }
    digest = bundle_digest(archives)
    database_path = home + "/.config/appsec/osv-" + digest
    for ecosystem in sorted(archives):
        archive = local / "ecosystems" / ecosystem / "all.zip"
        dest = database_path + "/osv-scanner/" + ecosystem
        subprocess.run(guest + ["mkdir", "-p", dest], check=True, env=env)
        subprocess.run(
            [lima, "copy", str(archive), "appsec:" + dest + "/all.zip.part"], check=True, env=env
        )
        subprocess.run(
            guest + ["mv", dest + "/all.zip.part", dest + "/all.zip"], check=True, env=env
        )
        # Public vulnerability data is mounted read-only into an unprivileged container.
        subprocess.run(guest + ["chmod", "0444", dest + "/all.zip"], check=True, env=env)
    return digest, database_path, min(built_at), verification


def main():
    lima = str(ROOT / ".local/vm-tools/bin/limactl")
    env = {**os.environ, "LIMA_HOME": str(ROOT / ".local/lima")}
    guest = [lima, "shell", "--workdir=/workspace", "appsec", "--"]
    home = subprocess.check_output(guest + ["printenv", "HOME"], text=True, env=env).strip()
    project = json.loads((ROOT / ".local/gitlab-selfhosted/state.json").read_text())["project_id"]
    local = ROOT / ".local/source-checks"
    local.mkdir(mode=0o700, exist_ok=True)
    digest, database_path, last_modified, verification = prepare_databases(
        local, guest, lima, env, home
    )
    config_path = ROOT / ".local/dev-env.json"
    updated = {}
    for scanner, (image, version) in IMAGES.items():
        if subprocess.run(guest + ["podman", "image", "exists", image], env=env).returncode:
            subprocess.run(guest + ["podman", "pull", image], check=True, env=env)
        version_output = subprocess.check_output(
            guest
            + [
                "podman",
                "run",
                "--rm",
                "--network=none",
                "--user=1000:1000",
                "--env=HOME=/tmp",
                "--entrypoint",
                "/osv-scanner" if scanner == "osv" else "checkov",
                image,
                "--version",
            ],
            text=True,
            env=env,
        )
        expected = f"osv-scanner version: {version}" if scanner == "osv" else version
        if expected not in version_output.splitlines():
            raise ValueError(f"Unexpected {scanner} version in pinned image")
        license_text = (ROOT / "scanners/adapters" / scanner / "LICENSE").read_bytes()
        profile = {
            "scanner_version": version,
            "image": image,
            "platform": "linux/arm64",
            "rules_sha256": hashlib.sha256(
                (ROOT / "scanners/adapters" / scanner / "config.yaml").read_bytes()
            ).hexdigest(),
            "license_reviewed": True,
            "license": "Apache-2.0",
            "license_sha256": hashlib.sha256(license_text).hexdigest(),
        }
        previous_settings = json.loads(config_path.read_text())
        previous_path = previous_settings.get(f"APPSEC_{scanner.upper()}_PROFILE")
        if previous_path:
            previous_profile = json.loads(Path(previous_path).read_text())
            for optional in ("go_resolution", "severity_policy"):
                if optional in previous_profile:
                    profile[optional] = previous_profile[optional]
        if scanner == "osv":
            profile.update(
                database_sha256=digest,
                database_path=database_path,
                database_schema="osv-ecosystems-zip-v2",
                database_built_at=last_modified.isoformat(),
                database_source=DATABASE_URL,
                database_verification=verification,
            )
        path = local / (
            scanner
            + "-"
            + hashlib.sha256(json.dumps(profile, sort_keys=True).encode()).hexdigest()
            + ".json"
        )
        private(path, profile)
        updated[f"APPSEC_{scanner.upper()}_PROFILE"] = str(path)
    config = json.loads(config_path.read_text())
    projects = set(filter(None, config.get("APPSEC_SOURCE_CHECK_PROJECT_IDS", "").split(",")))
    updated["APPSEC_SOURCE_CHECK_PROJECT_IDS"] = ",".join(sorted(projects | {project}))
    tmp = config_path.with_suffix(".source-checks.tmp")
    private(tmp, {**config, **updated})
    tmp.replace(config_path)
    enroll_worker("source-checks", ["osv", "checkov"])


if __name__ == "__main__":
    main()
