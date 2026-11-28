import json

import pytest
from core import codeql_ci, execution
from core.gates import BASELINE, capture, verdict
from core.models import Artifact, Finding, Observation
from django.utils import timezone
from rest_framework.test import APIClient

from tests.integration.test_execution import job as job
from tests.unit.test_semgrep import report as semgrep_report

pytestmark = pytest.mark.django_db


def sarif():
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CodeQL",
                        "semanticVersion": "2.27.5",
                        "rules": [
                            {
                                "id": "py/configuration",
                                "properties": {
                                    "security-severity": "7.5",
                                    "tags": ["external/cwe/cwe-489"],
                                },
                            }
                        ],
                    }
                },
                "automationDetails": {"id": "python/"},
                "invocations": [{"executionSuccessful": True}],
                "results": [
                    {
                        "ruleId": "py/configuration",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "demo.py"},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }


def test_ci_codeql_full_run_gate_and_report(job, settings, monkeypatch):
    run, lease, user, viewer = job
    settings.CODEQL_PERSONAL_PROJECTS = {str(run.project_id)}
    settings.CODEQL_CI_PROJECTS = set()
    assert not codeql_ci.enabled(run.project_id)
    settings.CODEQL_CI_PROJECTS = {str(run.project_id)}
    codeql = codeql_ci.enqueue(run, temporal=False)
    execution.store_report(lease["attempt_id"], semgrep_report([]))
    assert (
        execution.finalize(lease["attempt_id"], {"outcome": "completed", "exit_code": 0})["status"]
        == "running"
    )
    monkeypatch.setattr(codeql_ci, "scan", lambda *args: sarif())
    assert codeql_ci.process_next(None, None)
    run.refresh_from_db()
    assert run.status == "completed"
    assert Observation.objects.get().attempt.job_id == codeql.id
    assert Finding.objects.get().fingerprint_version == "codeql-v1"
    inputs = capture(run, timezone.now())
    state, reasons, _ = verdict(inputs, {**BASELINE, "required_scanners": ["codeql", "semgrep"]})
    assert state == "fail"
    assert any(r["scanner"] == "codeql" and r["code"] == "blocking_severity" for r in reasons)
    client = APIClient()
    client.force_authenticate(user)
    details = client.get(f"/api/v1/projects/{run.project_id}/findings?scanner=codeql").data[
        "results"
    ][0]
    assert details["cwes"] == ["CWE-489"] and details["start_line"] == 1
    artifact = Artifact.objects.get(attempt__job=codeql)
    response = client.get(f"/api/v1/artifacts/{artifact.id}/download")
    assert response.status_code == 200
    assert "codeql.sarif" in response["Content-Disposition"]
    jobs_url = f"/api/v1/scan-runs/{run.id}/jobs"
    job_row = next(j for j in client.get(jobs_url).data["results"] if j["scanner"] == "codeql")
    assert job_row["attempts"][0]["report_id"] == artifact.id
    assert json.loads(b"".join(response.streaming_content)) == sarif()
    client.force_authenticate(viewer)
    assert client.get(f"/api/v1/artifacts/{artifact.id}/download").status_code == 403
    assert all(j["attempt"]["report_id"] is None for j in client.get(jobs_url).data["results"])


def test_ci_codeql_missing_bundle_cannot_pass(job, settings, monkeypatch):
    run, lease, *_ = job
    settings.CODEQL_CI_PROJECTS = {str(run.project_id)}
    codeql = codeql_ci.enqueue(run, temporal=False)

    def unavailable(*args):
        raise FileNotFoundError()

    monkeypatch.setattr(codeql_ci, "scan", unavailable)
    assert codeql_ci.process_next(None, None)
    codeql.refresh_from_db()
    assert codeql.status == "failed"
    execution.store_report(lease["attempt_id"], semgrep_report([]))
    assert (
        execution.finalize(lease["attempt_id"], {"outcome": "completed", "exit_code": 0})["status"]
        == "failed"
    )


def test_ci_worker_with_local_bundle(job, settings):
    import os
    from pathlib import Path

    bundle = os.environ.get("APPSEC_CODEQL_TEST_BUNDLE")
    if not bundle:
        pytest.skip("Set APPSEC_CODEQL_TEST_BUNDLE for the local Docker integration")
    run, lease, *_ = job
    settings.CODEQL_CI_PROJECTS = {str(run.project_id)}
    codeql = codeql_ci.enqueue(run, temporal=False)
    assert codeql_ci.process_next(
        Path(bundle), os.environ.get("DOCKER_CONTEXT", "colima-appsec-gitlab")
    )
    codeql.refresh_from_db()
    assert (codeql.status, codeql.coverage) == ("succeeded", "complete")
    execution.store_report(lease["attempt_id"], semgrep_report([]))
    assert (
        execution.finalize(lease["attempt_id"], {"outcome": "completed", "exit_code": 0})["status"]
        == "completed"
    )


def test_mixed_report_requires_each_scheduled_language_and_offsets_observations(job):
    from copy import deepcopy

    run, *_ = job
    snapshot = run.snapshot
    snapshot.manifest = [{"path": "demo.py"}, {"path": "web.ts"}]
    profile = codeql_ci.profile_for(snapshot.manifest)
    report = sarif()
    js = deepcopy(report["runs"][0])
    js["automationDetails"]["id"] = "javascript/"
    report["runs"].append(js)
    for part in report["runs"]:
        part["results"][0]["locations"] = []
    assert profile["languages"] == ["javascript", "python"]
    assert [
        row["result_index"] for row in codeql_ci.parse_report(json.dumps(report), snapshot, profile)
    ] == [0, 1]
    report["runs"].pop()
    with pytest.raises(ValueError, match="coverage"):
        codeql_ci.parse_report(json.dumps(report), snapshot, profile)


def test_mixed_build_dependent_languages_block_full_coverage(job, settings, monkeypatch):
    run, lease, *_ = job
    settings.CODEQL_CI_PROJECTS = {str(run.project_id)}
    snapshot = run.snapshot
    snapshot.manifest = [
        *snapshot.manifest,
        {"path": "lib.rs"},
        {"path": "View.swift"},
        {"path": "App.kt"},
    ]
    codeql = codeql_ci.enqueue(run, temporal=False)
    assert codeql.profile["uncovered_languages"] == ["Rust"]
    execution.store_report(lease["attempt_id"], semgrep_report([]))
    execution.finalize(lease["attempt_id"], {"outcome": "completed", "exit_code": 0})
    snapshot.save(update_fields=["manifest"])
    import copy
    document = sarif()
    original_run = document["runs"][0]
    document["runs"] = [copy.deepcopy(original_run) for _ in range(3)]
    for language, row in zip(["java", "python", "swift"], document["runs"]):
        row["automationDetails"] = {"id": language + "/"}
    monkeypatch.setattr(codeql_ci, "scan", lambda *args: document)
    assert codeql_ci.process_next(None, None)
    codeql.refresh_from_db()
    run.refresh_from_db()
    assert codeql.status == "succeeded" and codeql.coverage == "partial"
    assert codeql.attempts.get().diagnostic_code == "codeql_uncovered:Rust"
    state, reasons, _ = verdict(
        capture(run, timezone.now()), {**BASELINE, "required_scanners": ["codeql"]}
    )
    assert state != "pass" and any(r["code"] == "incomplete_scanner" for r in reasons)


@pytest.mark.parametrize(
    "properties, expected",
    [
        ({"tags": ["maintainability", "correctness"]}, "info"),
        ({"tags": ["maintainability", "security"]}, "unknown"),
        ({"tags": ["maintainability"], "security-severity": "unavailable"}, "unknown"),
        ({"tags": ["reliability", "security"], "security-severity": "8.0"}, "high"),
        ({}, "unknown"),
    ],
)
def test_codeql_quality_observations_do_not_invent_security_ratings(properties, expected):
    from core.codeql_findings import rule_severity

    assert rule_severity({"properties": properties}) == expected
