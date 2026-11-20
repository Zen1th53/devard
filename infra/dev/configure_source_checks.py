"""Activate the prototype OSV PyPI and Checkov Terraform/Dockerfile scanners on its GitLab project."""

import hashlib
import json
import os
import subprocess
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime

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
DATABASE_URL = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"


def main():
    lima = str(ROOT / ".local/vm-tools/bin/limactl")
    env = {**os.environ, "LIMA_HOME": str(ROOT / ".local/lima")}
    guest = [lima, "shell", "--workdir=/workspace", "appsec", "--"]
    home = subprocess.check_output(guest + ["printenv", "HOME"], text=True, env=env).strip()
    project = json.loads((ROOT / ".local/gitlab-selfhosted/state.json").read_text())["project_id"]
    local = ROOT / ".local/source-checks"
    local.mkdir(mode=0o700, exist_ok=True)
    archive = local / "all.zip"
    size = 0
    digest = hashlib.sha256()
    with requests.get(DATABASE_URL, timeout=(10, 60), stream=True) as response:
        response.raise_for_status()
        last_modified = parsedate_to_datetime(response.headers["last-modified"])
        if (
            not timedelta(minutes=-5)
            <= datetime.now(timezone.utc) - last_modified
            <= timedelta(hours=72)
        ):
            raise ValueError("OSV PyPI database freshness")
        with archive.open("wb") as out:
            for block in response.iter_content(1024 * 1024):
                size += len(block)
                if size > 256 * 1024 * 1024:
                    raise ValueError("OSV PyPI database size")
                digest.update(block)
                out.write(block)
    database_path = home + "/.config/appsec/osv-" + digest.hexdigest()
    destination = database_path + "/osv-scanner/PyPI"
    subprocess.run(guest + ["mkdir", "-p", destination], check=True, env=env)
    subprocess.run(
        [lima, "copy", str(archive), "appsec:" + destination + "/all.zip.part"], check=True, env=env
    )
    subprocess.run(
        guest + ["mv", destination + "/all.zip.part", destination + "/all.zip"], check=True, env=env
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
        if scanner == "osv":
            profile.update(
                database_sha256=digest.hexdigest(),
                database_path=database_path,
                database_schema="osv-pypi-zip-v1",
                database_built_at=last_modified.isoformat(),
                database_source=DATABASE_URL,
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
