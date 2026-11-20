import hashlib
import json
import math
import re
from urllib.parse import unquote, urlsplit

from django.db import transaction
from django.utils import timezone

from .models import CodeQLLocation, Finding, PersonalCodeQLJob, Project


def rule_severity(rule):
    properties = rule.get("properties", {})
    tags = set(properties.get("tags", []))
    quality = {
        "quality",
        "maintainability",
        "reliability",
        "correctness",
        "readability",
        "performance",
        "efficiency",
        "accuracy",
    }
    if "security-severity" not in properties and "security" not in tags and tags & quality:
        return "info"
    try:
        score = float(rule.get("properties", {}).get("security-severity", ""))
    except (ValueError, TypeError):
        return "unknown"
    if not math.isfinite(score) or not 0 <= score <= 10:
        return "unknown"
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def rows(report, manifest):
    paths = {row["path"] for row in manifest}
    offset = 0
    for run in report["runs"]:
        yield from run_rows(run, paths, offset)
        offset += len(run["results"])


def run_rows(run, paths, offset):
    components = [run["tool"]["driver"], *run["tool"].get("extensions", [])]
    rules = {r["id"]: r for component in components for r in component.get("rules", [])}
    for index, item in enumerate(run["results"], start=offset):
        rule_id = item["ruleId"]
        rule = rules.get(rule_id, {})
        if not rule_id or len(rule_id) > 200:
            raise ValueError("Некорректный идентификатор правила CodeQL")
        physical = (item.get("locations") or [{}])[0].get("physicalLocation", {})
        artifact = physical.get("artifactLocation", {})
        if (
            not artifact.get("uri")
            and type(artifact.get("index")) is int
            and 0 <= artifact["index"] < len(run.get("artifacts", []))
        ):
            artifact = run["artifacts"][artifact["index"]]["location"]
        raw = urlsplit(artifact.get("uri", ""))
        path = (
            unquote(raw.path).removeprefix("/tmp/source/")
            if raw.scheme in {"", "file"} and not raw.netloc
            else ""
        )
        path = path if path in paths else ""
        line = physical.get("region", {}).get("startLine")
        line = line if path and type(line) is int and 0 < line < 2**31 else None
        identity = [rule_id, path, line, item.get("partialFingerprints", {})]
        if not path:
            identity.append(item.get("message", {}))
        fp = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
        severity = rule_severity(rule)
        cwes = sorted(
            {
                "CWE-" + str(int(m[1]))
                for tag in rule.get("properties", {}).get("tags", [])
                if (m := re.fullmatch(r"external/cwe/cwe-(\d{1,6})", tag, re.I))
            }
        )
        yield {
            "rule_id": rule_id,
            "title": (rule.get("shortDescription", {}).get("text") or rule_id)[:200],
            "path": path,
            "start_line": line,
            "end_line": line,
            "context_sha256": fp,
            "severity": severity,
            "original_severity": severity,
            "result_index": index,
            "metadata": {"cwes": cwes},
            "snippet": "",
        }


@transaction.atomic
def complete(job, report):
    # Serialize identical findings from concurrent snapshots within the project.
    Project.objects.select_for_update(no_key=True).get(pk=job.snapshot.project_id)
    locked = PersonalCodeQLJob.objects.select_for_update().get(pk=job.pk)
    if locked.status != "running":
        return
    for item in rows(report, job.snapshot.manifest):
        fp, severity = item["context_sha256"], item["severity"]
        finding, _ = Finding.objects.get_or_create(
            project_id=job.snapshot.project_id,
            fingerprint_version="codeql-v1",
            fingerprint=fp,
            defaults={
                "path": item["path"],
                "title": item["title"],
                "rule_id": item["rule_id"],
                "severity": severity,
            },
        )
        finding.severity = severity
        if finding.status == "resolved":
            finding.status = "reopened"
            finding.triage_revision += 1
        finding.save(update_fields=["last_seen", "severity", "status", "triage_revision"])
        CodeQLLocation.objects.get_or_create(
            job=locked,
            finding=finding,
            defaults={"start_line": item["start_line"], "cwes": item["metadata"]["cwes"]},
        )
    locked.report = report
    locked.findings = sum(len(run["results"]) for run in report["runs"])
    uncovered = report.get("properties", {}).get("asocUncoveredLanguages", [])
    if uncovered:
        locked.diagnostic = "Частичное покрытие. Пропущены " + ", ".join(uncovered)
    locked.finished_at = timezone.now()
    locked.status = "completed"
    locked.save(update_fields=["report", "findings", "finished_at", "status", "diagnostic"])
