"""Execute two opt-in scanners against read-only, type-filtered source files."""

import hashlib
import json
from pathlib import Path

from .source_checks import pins, report, rows_from_engine, selected_paths


def stage_inputs(scanner, workspace, manifest):
    selected = workspace / "selected"
    selected.mkdir(mode=0o755)
    staged = False
    for path in selected_paths(scanner, manifest):
        source = workspace / "input" / path
        content = source.read_bytes()
        if scanner == "osv":
            allowed = pins(content)
            content = "".join(f"{name}=={version}\n" for name, version in sorted(allowed)).encode()
        if not content:
            continue
        target = selected / path
        target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        target.write_bytes(content)
        target.chmod(0o444)
        staged = True
    return staged


def database(job):
    path = Path(job["database_path"]) / "osv-scanner/PyPI/all.zip"
    with path.open("rb") as source:
        digest = hashlib.sha256()
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    if digest.hexdigest() != job["profile"]["database_sha256"]:
        raise ValueError("osv_database_mismatch")


def argv(base, job, workspace):
    scanner = job["scanner"]
    base[base.index(str(workspace / "input") + ":/input:ro,Z")] = (
        str(workspace / "selected") + ":/input:ro,Z"
    )
    if scanner == "osv":
        base += [
            "--volume",
            str(job["database_path"]) + ":/db:ro,Z",
            "--env=OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/db",
        ]
        args = [
            "/osv-scanner",
            "scan",
            "source",
            "--offline",
            "--format=json",
            "--lockfile=/input/requirements.txt",
        ]
    else:
        args = [
            "checkov",
            "--config-file",
            "/rules.yaml",
            "--directory",
            "/input",
            "-o",
            "json",
        ]
    wrapper = (
        '"$@" > /output/report.json 2>/dev/null; code=$?; '
        'printf \'{"exit_code":%s}\' "$code" > /output/exit-code.tmp; '
        "mv /output/exit-code.tmp /output/exit-code.json; sleep 1000"
    )
    return base + [
        "--entrypoint=/bin/sh",
        job["profile"]["image"],
        "-c",
        wrapper,
        "collector",
        *args,
    ]


def collect(job, raw, exit_code):
    if len(raw) > 20 * 1024 * 1024:
        raise ValueError("report_too_large")
    output = json.loads(raw)
    scanner, profile = job["scanner"], job["profile"]
    rows = rows_from_engine(scanner, output, profile["scanner_version"], exit_code)
    checked = None
    if scanner == "checkov" and profile.get("parser_version") == "checkov-ci-v1":
        paths = set()
        documents = output if isinstance(output, list) else [output]
        for document in documents:
            results = document["results"]
            summary = document["summary"]
            if summary["skipped"] or results["skipped_checks"]:
                break
            if summary["passed"] != len(results["passed_checks"]):
                raise ValueError("checkov_scan_incomplete")
            for check in results["passed_checks"] + results["failed_checks"]:
                path = check["file_abs_path"]
                if not path.startswith("/input/"):
                    raise ValueError("unknown_check_file")
                paths.add(path[7:])
        else:
            checked = sorted(paths)
        if checked is None:
            checked = []
    return report(scanner, profile, rows, checked_files=checked)
