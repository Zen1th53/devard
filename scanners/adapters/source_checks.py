"""Bounded Checkov IaC and OSV PyPI reports with evidence bound to the source snapshot."""

import hashlib
import json
import re
from collections import defaultdict
from pathlib import PurePosixPath

CHECKS = {
    "CKV_AWS_16": "Enable RDS encryption at rest",
    "CKV_AWS_17": "Disable public access to RDS",
    "CKV_DOCKER_2": "Add a container health check",
    "CKV_DOCKER_3": "Run the container as a non-root user",
    "CKV_DOCKER_7": "Pin the base image version",
}
PIN = re.compile(r"([a-zA-Z0-9][\w.-]{0,199})\s*==\s*([a-zA-Z0-9][\w.!+-]{0,149})", re.ASCII)
ADVISORY = re.compile(
    r"(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9-]+|PYSEC-\d{4}-\d+|[A-Z][A-Z0-9-]{1,30}-[a-zA-Z0-9.-]{1,80})"
)
LEVELS = ("unknown", "low", "medium", "high", "critical")
MAX_INPUT = 4 * 1024 * 1024


def checkov_path(path):
    filename = PurePosixPath(path)
    return (
        not filename.is_absolute()
        and ".." not in filename.parts
        and (filename.name == "Dockerfile" or filename.suffix == ".tf")
    )


def selected_paths(scanner, manifest, *, expanded=True):
    from .source_full import eligible, named_iac

    paths = {
        item["path"]: item["bytes"]
        for item in manifest
        if (
            (
                eligible(scanner, item["path"])
                and (scanner == "osv" or named_iac(item["path"]) or item.get("iac"))
            )
            if expanded
            else (
                checkov_path(item["path"])
                if scanner == "checkov"
                else item["path"] == "requirements.txt"
            )
        )
    }
    file_limit, byte_limit = (2000, 64 * 1024 * 1024) if expanded else (250, MAX_INPUT)
    if len(paths) > file_limit or sum(paths.values()) > byte_limit:
        raise ValueError("source_scope_too_large")
    return sorted(paths)


def pins(content):
    result = defaultdict(list)
    for index, line in enumerate(content.decode("utf-8-sig").splitlines(), 1):
        match = PIN.fullmatch(line.partition("#")[0].strip())
        if match:
            name, version = match.groups()
            result[(re.sub("[-_.]+", "-", name).lower(), version)].append(index)
    return result


def rows_from_engine(scanner, output, version, exit_code):
    if exit_code not in (0, 1):
        raise ValueError("engine_failed")
    if scanner == "checkov":
        rows = []
        for document in output if isinstance(output, list) else [output]:
            summary = document["summary"]
            if (
                document["check_type"] not in {"terraform", "dockerfile"}
                or summary["checkov_version"] != version
                or summary["parsing_errors"]
                or summary["failed"] != len(document["results"]["failed_checks"])
            ):
                raise ValueError("checkov_scan_incomplete")
            for check in document["results"]["failed_checks"]:
                absolute = check["file_abs_path"]
                if (
                    not absolute.startswith("/input/")
                    or not checkov_path(absolute[7:])
                    or check["check_id"] not in CHECKS
                ):
                    raise ValueError("unknown_check_or_file")
                path = absolute[7:]
                rule = check["check_id"]
                if rule.startswith("CKV_AWS_"):
                    resource = check["resource"]
                    if not re.fullmatch(r"aws_db_instance\.[\w-]{1,160}", resource):
                        raise ValueError("invalid_resource")
                else:
                    resource = "Dockerfile.FROM" if rule == "CKV_DOCKER_7" else "Dockerfile"
                rows.append([rule, path, resource, *check["file_line_range"]])
        if bool(rows) != bool(exit_code):
            raise ValueError("checkov_exit_report_mismatch")
        return rows
    advisories = {}
    for result in output["results"]:
        if result["source"] != {"path": "/input/requirements.txt", "type": "lockfile"}:
            raise ValueError("unknown_lockfile")
        for entry in result["packages"]:
            package = entry["package"]
            if package["ecosystem"] != "PyPI":
                raise ValueError("unexpected_ecosystem")
            for advisory in entry["vulnerabilities"]:
                aliases = advisory.get("aliases", [])
                cves = sorted(a for a in aliases if re.fullmatch(r"CVE-\d{4}-\d{4,}", a))
                rule = cves[0] if cves else advisory["id"]
                severity = str(advisory.get("database_specific", {}).get("severity", "")).lower()
                key = (rule, package["name"], package["version"])
                known = advisories.get(key, "unknown")
                advisories[key] = max(
                    known, severity if severity in LEVELS else "unknown", key=LEVELS.index
                )
    if bool(advisories) != bool(exit_code):
        raise ValueError("osv_exit_report_mismatch")
    return [[*key, severity] for key, severity in sorted(advisories.items())]


def report(scanner, profile, rows, checked_files=None, advisories=None):
    return json.dumps(
        {
            "scanner": scanner,
            "version": profile["scanner_version"],
            "database": profile.get("database_sha256"),
            "rows": rows,
            **({"advisories": advisories} if advisories is not None else {}),
            **({"checked_files": checked_files} if checked_files is not None else {}),
        }
    ).encode()


def parse_report(raw, scanner, sources, profile):
    try:
        data = json.loads(raw)
        from .source_full import PROFILE_IDS, parse

        if profile.get("id") == PROFILE_IDS[scanner]:
            return parse(data, scanner, sources, profile)
        rows = data["rows"]
        ci = profile.get("parser_version") == scanner + "-ci-v1"
        expected_keys = {"scanner", "version", "database", "rows"}
        if ci and scanner == "checkov":
            expected_keys.add("checked_files")
        if (
            set(data) != expected_keys
            or data["scanner"] != scanner
            or data["version"] != profile["scanner_version"]
            or data["database"] != profile.get("database_sha256")
            or not isinstance(rows, list)
            or len(rows) > 10000
        ):
            raise ValueError()
        path = "requirements.txt"
        if sum(len(value) for value in sources.values()) > MAX_INPUT:
            raise ValueError()
        pinned = pins(sources.get(path, b"")) if scanner == "osv" else {}
        if not any(sources.values()) or (scanner == "osv" and not pinned):
            if rows:
                raise ValueError()
            return [], "unsupported"
        lines_by_path = {
            name: value.decode("utf-8-sig").splitlines() for name, value in sources.items()
        }
        findings = []
        for row in rows:
            if scanner == "osv":
                rule, name, version, severity = row
                if not PIN.fullmatch(f"{name}=={version}"):
                    raise ValueError()
                key = (re.sub("[-_.]+", "-", name).lower(), version)
                if not ADVISORY.fullmatch(rule) or key not in pinned or severity not in LEVELS:
                    raise ValueError()
                start = end = pinned[key][0]
                title = f"{rule} in {name} {version}"
                identity = list(key)
                metadata = {
                    "package_name": name,
                    "package_version": version,
                    "vulnerability_id": rule,
                    "ecosystem": "PyPI",
                    "verification": "scanner-claimed",
                    "advisory": "https://osv.dev/vulnerability/" + rule,
                }
            else:
                rule, path, resource, start, end = row
                if not checkov_path(path):
                    raise ValueError()
                if rule.startswith("CKV_AWS_"):
                    if not path.endswith(".tf") or not re.fullmatch(
                        r"aws_db_instance\.[\w-]{1,160}", resource
                    ):
                        raise ValueError()
                elif PurePosixPath(path).name != "Dockerfile" or resource != (
                    "Dockerfile.FROM" if rule == "CKV_DOCKER_7" else "Dockerfile"
                ):
                    raise ValueError()
                lines = lines_by_path[path]
                title = CHECKS[rule]
                if (
                    type(start) is not int
                    or type(end) is not int
                    or not 1 <= start <= end <= len(lines)
                ):
                    raise ValueError()
                severity = "unknown"
                identity = (
                    [resource, lines[start - 1]]
                    if rule.startswith("CKV_AWS_")
                    else [lines[start - 1]]
                )
                metadata = {
                    "resource": resource,
                    "verification": "scanner-claimed",
                }
            findings.append(
                {
                    "result_index": len(findings),
                    "rule_id": rule,
                    "path": path,
                    "start_line": start,
                    "end_line": end,
                    "context_sha256": hashlib.sha256(json.dumps(identity).encode()).hexdigest(),
                    "title": title[:200],
                    "severity": severity,
                    "original_severity": severity,
                    "snippet": lines_by_path[path][start - 1][:500] if scanner == "osv" else "",
                    "metadata": metadata,
                }
            )
        coverage = "partial"
        if ci and scanner == "osv":
            # The approved offline profile analyzes PyPI pins. Constraints, includes and
            # indexes must not silently turn an incomplete dependency inventory green.
            lines = (line.partition("#")[0].strip() for line in lines_by_path[path])
            if all(PIN.fullmatch(line) for line in lines if line):
                coverage = "complete"
        if ci and scanner == "checkov":
            checked = data["checked_files"]
            if not isinstance(checked, list) or not set(checked) <= set(sources):
                raise ValueError()
            if set(checked) == set(sources):
                coverage = "complete"
        return findings, coverage
    except (AttributeError, IndexError, KeyError, TypeError, ValueError) as exc:
        raise ValueError("invalid_source_check_report") from exc
