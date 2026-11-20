"""Trusted offline Trivy argv, database verification and report envelope."""

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .parser import MAX_REPORT


def database(profile, path):
    path = Path(path)
    with (path / "db/trivy.db").open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    metadata = json.loads((path / "db/metadata.json").read_text())
    built = datetime.fromisoformat(metadata["UpdatedAt"].replace("Z", "+00:00"))
    if (
        digest != profile["database_sha256"]
        or str(metadata["Version"]) != profile["database_schema"]
        or metadata["UpdatedAt"] != profile["database_built_at"]
        or built.tzinfo is None
        or not timedelta(minutes=-5) <= datetime.now(timezone.utc) - built <= timedelta(hours=72)
    ):
        raise ValueError("trivy_database_changed_or_expired")
    return digest


def add_argv(base, job):
    wrapper = 'trivy "$@" >/dev/null 2>&1; code=$?; printf \'{"exit_code":%s}\' "$code" > /output/exit-code.tmp; mv /output/exit-code.tmp /output/exit-code.json; sleep 1000'
    return [
        *base,
        "--volume",
        str(job["database_path"]) + ":/db:ro,Z",
        "--entrypoint=/bin/sh",
        job["profile"]["image"],
        "-c",
        wrapper,
        "appsec-collector",
        "sbom",
        "--config=/rules.yaml",
        "--cache-dir=/db",
        "--skip-db-update",
        "--skip-java-db-update",
        "--offline-scan",
        "--disable-telemetry",
        "--skip-version-check",
        "--skip-vex-repo-update",
        "--scanners=vuln",
        "--list-all-pkgs=true",
        "--detection-priority=comprehensive",
        "--pkg-types=os,library",
        "--ignorefile=",
        "--format=json",
        "--output=/output/report.json",
        "/input/sbom.json",
    ]


def envelope(raw, input_bytes, profile):
    if len(raw) > MAX_REPORT:
        raise ValueError("trivy_report_limit")
    result = {
        "schema": "appsec-trivy-sbom-v1",
        "scanner": {"name": "trivy", "version": profile["scanner_version"]},
        "input_sbom_sha256": hashlib.sha256(input_bytes).hexdigest(),
        "database": {
            "sha256": profile["database_sha256"],
            "built_at": profile["database_built_at"],
            "schema": profile["database_schema"],
            "source": profile["database_source"],
        },
        "report": json.loads(raw),
    }
    encoded = json.dumps(result, separators=(",", ":")).encode()
    if len(encoded) > MAX_REPORT:
        raise ValueError("trivy_report_limit")
    return encoded
