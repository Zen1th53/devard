import json
from pathlib import Path

import pytest
from core import execution
from core.gates import evaluate
from core.models import Finding, Membership, Organization, Project, ScannerJob, ScanRun
from core.triage import decide
from django.contrib.auth import get_user_model
from jsonschema import Draft202012Validator, FormatChecker
from rest_framework.test import APIClient

from tests.integration.test_execution import job as job
from tests.unit.test_semgrep import report, result

pytestmark = pytest.mark.django_db


def client(user):
    c = APIClient()
    c.force_authenticate(user)
    return c


def validate(name, response):
    contract = json.loads(Path("packages/contracts/openapi.json").read_text())
    Draft202012Validator(
        {"$ref": "#/components/schemas/" + name, "components": contract["components"]},
        format_checker=FormatChecker(),
    ).validate(json.loads(response.content))


def test_overview_counts_trend_manual_closures_and_latest_run_gate(job):
    run, leased, user, viewer = job
    execution.store_report(leased["attempt_id"], report([result()]))
    execution.finalize(leased["attempt_id"], {"exit_code": 0, "outcome": "completed"})
    f = Finding.objects.get()
    Membership.objects.create(project=run.project, user=user, role="security_analyst")
    endpoint = f"/api/v1/projects/{run.project_id}/overview"
    before = client(viewer).get(endpoint)
    assert before.status_code == 200
    validate("Overview", before)
    assert before.data["active_findings"] == 1
    assert before.data["severity_counts"] == {"high": 1}
    assert len(before.data["trend"]) == 30 and before.data["weekly"]["new"] == 1
    assert before.data["categories"][0] == {"name": "SAST", "count": 1}
    assert before.data["runs"][0]["jobs_finished"] == 1
    assert before.data["runs"][0]["severity_counts"] == {"high": 1}
    assert before.data["latest_gate"] is None
    evaluate(user, run.id)
    assert (
        client(viewer).get(endpoint).data["latest_gate"]["status"] == "error"
    )  # Only one scanner in fixture.
    decide(user, f.id, "resolved", "active", "Manual review", 0)
    after = client(viewer).get(endpoint).data
    assert after["active_findings"] == 0 and after["total_findings"] == 1
    assert after["weekly"]["resolved"] == 1
    assert (
        client(viewer)
        .get(f"/api/v1/projects/{run.project_id}/findings?active_only=true")
        .data["results"]
        == []
    )
    assert after["runs"][0]["severity_counts"] == {"high": 1}
    new = ScanRun.objects.create(
        project=run.project,
        snapshot=run.snapshot,
        created_by=user,
        idempotency_key="new",
        request_sha256="a" * 64,
        profile={},
        status="queued",
    )
    assert client(viewer).get(endpoint).data["latest_gate"] is None
    assert client(viewer).get(endpoint).data["runs"][0]["run"]["id"] == new.id


def test_activity_counts_all_accessible_projects_not_foreign(job):
    run, _, user, viewer = job
    c = client(viewer)
    assert c.get("/api/v1/activity").data["running_jobs"] == 1
    foreign = Project.objects.create(
        organization=Organization.objects.create(name="foreign"), name="foreign"
    )
    other = ScanRun.objects.create(
        project=foreign,
        snapshot=run.snapshot,
        created_by=user,
        idempotency_key="foreign",
        request_sha256="a" * 64,
        profile={},
        status="running",
    )
    ScannerJob.objects.create(run=other, scanner="gitleaks", status="running")
    assert c.get("/api/v1/activity").data["running_jobs"] == 1
    Membership.objects.create(user=viewer, project=foreign, role="viewer")
    response = c.get("/api/v1/activity")
    assert response.data["running_jobs"] == 2
    validate("Activity", response)
    Membership.objects.filter(user=viewer, project=foreign).delete()
    assert c.get("/api/v1/activity").data["running_jobs"] == 1
    outsider = get_user_model().objects.create_user(username="outsider", is_superuser=True)
    for suffix in ["overview", "scan-capabilities"]:
        assert (
            client(outsider).get(f"/api/v1/projects/{run.project_id}/{suffix}").status_code == 404
        )
    assert client(outsider).get("/api/v1/activity").data["running_jobs"] == 0


def test_findings_filters_metadata_and_invalid_input(job):
    run, leased, user, viewer = job
    execution.store_report(leased["attempt_id"], report([result()]))
    execution.finalize(leased["attempt_id"], {"exit_code": 0, "outcome": "completed"})
    endpoint = f"/api/v1/projects/{run.project_id}/findings"
    c = client(viewer)
    for query in [
        "severity=high",
        "scanner=semgrep",
        "source=sast",
        "status=open",
        "q=CWE-95",
        "q=demo.py",
        "q=eval",
    ]:
        response = c.get(endpoint + "?" + query)
        assert response.status_code == 200 and len(response.data["results"]) == 1, query
        f = response.data["results"][0]
        assert f["scanners"] == ["semgrep"] and f["cwes"] == ["CWE-95"] and f["start_line"] == 1
        assert "snippet" not in f and "report_id" not in f
    for query in ["severity=critical", "scanner=grype", "source=dast", "disposition=false_positive"]:
        assert c.get(endpoint + "?" + query).data["results"] == []
    for query in [
        "severity=urgent",
        "source=not-a-source",
        "scanner=made-up",
        "status=bad",
        "q=" + "a" * 201,
    ]:
        assert c.get(endpoint + "?" + query).status_code == 400
    capability = c.get(f"/api/v1/projects/{run.project_id}/scan-capabilities")
    validate("ScanCapabilities", capability)
    assert [s["ready"] for s in capability.data["static_scanners"]] == [True, False, False, False, False, False, False]
    assert not capability.data["git_available"] and not capability.data["dast_available"]


def test_filters_apply_before_the_hundred_row_page(job):
    import uuid

    run, _, _, viewer = job
    Finding.objects.bulk_create(
        [
            Finding(
                id=uuid.UUID(int=i),
                project=run.project,
                title="ordinary",
                rule_id="fixture",
                path="demo.py",
                severity="low",
                fingerprint=str(i).zfill(64),
            )
            for i in range(1, 106)
        ]
    )
    target = Finding.objects.create(
        id=uuid.UUID(int=10000),
        project=run.project,
        title="target",
        rule_id="fixture",
        path="demo.py",
        severity="critical",
        fingerprint="f" * 64,
    )
    response = client(viewer).get(f"/api/v1/projects/{run.project_id}/findings?severity=critical")
    assert [r["id"] for r in response.data["results"]] == [target.id]
    assert response.data["next_cursor"] is None
