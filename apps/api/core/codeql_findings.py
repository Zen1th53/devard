import hashlib
import json
import math
import re
from urllib.parse import unquote, urlsplit

from django.db import transaction
from django.utils import timezone

from .models import CodeQLLocation, Finding, PersonalCodeQLJob, Project


def rule_severity(rule):
    try:
        score = float(rule.get("properties", {}).get("security-severity", ""))
    except (ValueError, TypeError):
        return "unknown"
    if not math.isfinite(score) or not 0 <= score <= 10:
        return "unknown"
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


@transaction.atomic
def complete(job, report):
    # Serialize identical findings from concurrent snapshots within the project.
    Project.objects.select_for_update(no_key=True).get(pk=job.snapshot.project_id)
    locked = PersonalCodeQLJob.objects.select_for_update().get(pk=job.pk)
    if locked.status != "running":
        return
    run = report["runs"][0]
    components = [run["tool"]["driver"], *run["tool"].get("extensions", [])]
    rules = {r["id"]: r for component in components for r in component.get("rules", [])}
    paths = {row["path"] for row in job.snapshot.manifest}
    for item in run["results"]:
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
        finding, _ = Finding.objects.get_or_create(
            project_id=job.snapshot.project_id,
            fingerprint_version="codeql-v1",
            fingerprint=fp,
            defaults={
                "path": path,
                "title": (rule.get("shortDescription", {}).get("text") or rule_id)[:200],
                "rule_id": rule_id,
                "severity": severity,
            },
        )
        finding.severity = severity
        if finding.status == "resolved":
            finding.status = "reopened"
            finding.triage_revision += 1
        finding.save(update_fields=["last_seen", "severity", "status", "triage_revision"])
        cwes = sorted(
            {
                "CWE-" + str(int(m[1]))
                for tag in rule.get("properties", {}).get("tags", [])
                if (m := re.fullmatch(r"external/cwe/cwe-(\d{1,6})", tag, re.I))
            }
        )
        CodeQLLocation.objects.get_or_create(
            job=locked, finding=finding, defaults={"start_line": line, "cwes": cwes}
        )
    locked.report = report
    locked.findings = len(run["results"])
    locked.finished_at = timezone.now()
    locked.status = "completed"
    locked.save(update_fields=["report", "findings", "finished_at", "status"])
