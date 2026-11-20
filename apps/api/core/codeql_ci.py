"""CodeQL participates in the same fenced jobs, evidence and gate as other static engines."""

import json
import subprocess
import uuid
from concurrent.futures import ThreadPoolExecutor, wait
from types import SimpleNamespace

from django.conf import settings

from services.codeql.languages import TOOLS, languages_for, uncovered_languages
from services.codeql.runtime import BUNDLE_SHA, IMAGE, scan

from . import execution
from .codeql_findings import rows
from .models import ScannerJob, ScanRun
from .services import Conflict


def all_private():
    return settings.CODEQL_CI_PROJECTS == {"all-private"}


def enabled(project_id, origin=None):
    if all_private():
        return bool(
            origin and origin.get("kind") == "gitlab" and origin.get("visibility") == "private"
        )
    return str(project_id) in settings.CODEQL_CI_PROJECTS


def profile_for(manifest):
    languages = languages_for(manifest)
    return {
        "id": "codeql-multilang-security-and-quality",
        "languages": languages,
        "uncovered_languages": uncovered_languages(manifest),
        "scanner_version": "2.27.5",
        "rules_sha256": BUNDLE_SHA,
        "toolchains": {lang: TOOLS[lang][2] for lang in languages if lang in TOOLS},
        "image": IMAGE,
        "platform": "linux/arm64",
        "parser_version": "codeql-sarif-v2",
    }


def enqueue(run, temporal):
    if not enabled(run.project_id, run.snapshot.origin):
        raise ValueError("CodeQL CI is not configured for this project")
    return ScannerJob.objects.create(
        run=run,
        scanner="codeql",
        required=True,
        max_attempts=2,
        status="blocked" if temporal else "queued",
        profile=profile_for(run.snapshot.manifest),
    )


def parse_report(content, snapshot, profile=None):
    manifest = snapshot.manifest
    try:
        report = json.loads(content)
        runs = report["runs"]
        if not runs or report["version"] != "2.1.0":
            raise ValueError("CodeQL SARIF verification failed")
        if profile and profile.get("parser_version") == "codeql-sarif-v2":
            expected = languages_for(manifest)
            actual = sorted(run["automationDetails"]["id"] for run in runs)
            if expected != profile["languages"] or actual != [lang + "/" for lang in expected]:
                raise ValueError("Incomplete CodeQL language coverage")
        elif len(runs) != 1 or "python" not in languages_for(manifest):
            raise ValueError("Invalid legacy CodeQL coverage")
        for run in runs:
            driver = run["tool"]["driver"]
            if (
                driver["name"] != "CodeQL"
                or driver["semanticVersion"] != "2.27.5"
                or not run["invocations"]
                or any(i["executionSuccessful"] is not True for i in run["invocations"])
                or not isinstance(run["results"], list)
            ):
                raise ValueError("CodeQL SARIF verification failed")
        parsed = list(rows(report, manifest))
        paths = {r["path"] for r in parsed if r["path"] and r["start_line"]}
        if paths:
            sources = execution.sources_for(snapshot, paths.__contains__)
            lines = {
                path: data.decode("utf-8", "replace").splitlines() for path, data in sources.items()
            }
            for row in parsed:
                line = row["start_line"]
                source = lines.get(row["path"], [])
                if line and line <= len(source):
                    row["snippet"] = source[line - 1][:16000]
        return parsed
    except (AttributeError, TypeError, KeyError, IndexError) as error:
        raise ValueError("Invalid CodeQL SARIF") from error


def process_next(bundle, context):
    if not settings.CODEQL_CI_PROJECTS:
        return False
    scope = (
        {"snapshot__origin__kind": "gitlab", "snapshot__origin__visibility": "private"}
        if all_private()
        else {"project_id__in": settings.CODEQL_CI_PROJECTS}
    )
    lease = execution.lease("codeql-ci", ["codeql"], run_scope=scope)
    if not lease:
        return False
    run = ScanRun.objects.select_related("snapshot").get(id=lease["run_id"])
    attempt = lease["attempt_id"]
    outcome = {"outcome": "failed", "exit_code": None}
    try:
        execution.heartbeat(attempt)
        # Storage and subprocess work can block. Keep database mutations in this thread.
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(
                scan,
                SimpleNamespace(
                    snapshot=run.snapshot, id=uuid.UUID(attempt), profile=lease["profile"]
                ),
                bundle,
                context,
            )
            while not future.done():
                if not wait([future], timeout=15).done:
                    execution.heartbeat(attempt)
            report = future.result()
        execution.store_report(attempt, json.dumps(report, separators=(",", ":")).encode())
        outcome = {"outcome": "completed", "exit_code": 0}
    except Conflict:
        return True  # Cancellation or lease loss already fenced this result.
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        pass
    try:
        execution.finalize(attempt, outcome)
    except Conflict:
        pass
    return True
