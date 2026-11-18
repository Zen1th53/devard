import json
from datetime import timedelta
from pathlib import Path

import pytest
from core.gates import BASELINE, digest
from core.models import (
    GateEvaluation,
    Membership,
    OrganizationMembership,
    PolicyVersion,
    Project,
    ScanRun,
)
from django.contrib.auth import get_user_model
from django.utils import timezone
from jsonschema import Draft202012Validator, FormatChecker
from rest_framework.test import APIClient

from tests.integration.test_execution import job as job

pytestmark = pytest.mark.django_db


def client(user):
    c = APIClient()
    c.force_authenticate(user)
    return c


def gate(run, user, status="pass", expires=None):
    policy, _ = PolicyVersion.objects.get_or_create(
        version=BASELINE["version"], defaults={"document": BASELINE, "sha256": digest(BASELINE)}
    )
    return GateEvaluation.objects.create(
        run=run,
        policy=policy,
        actor=user,
        evaluated_at=timezone.now(),
        expires_at=expires or timezone.now() + timedelta(hours=1),
        status=status,
        inputs={},
        input_sha256="a" * 64,
        reasons=[],
    )


def test_portfolio_scope_live_progress_and_unassessed_projects(job):
    run, _, user, viewer = job
    c = client(viewer)
    response = c.get("/api/v1/projects/portfolio")
    assert response.status_code == 200
    row = response.data["results"][0]
    assert row["project"]["id"] == run.project_id and row["gate_status"] == "not_evaluated"
    assert (
        row["has_active_run"]
        and row["scan"]["jobs_total"] == 1
        and row["scan"]["jobs_finished"] == 0
    )
    contract = json.loads(Path("packages/contracts/openapi.json").read_text())
    Draft202012Validator(
        {"$ref": "#/components/schemas/Portfolio", "components": contract["components"]},
        format_checker=FormatChecker(),
    ).validate(json.loads(response.content))
    outsider = get_user_model().objects.create_user(username="outside", is_superuser=True)
    assert client(outsider).get("/api/v1/projects/portfolio").data["total"] == 0
    Membership.objects.filter(project=run.project, user=viewer).delete()
    assert c.get("/api/v1/projects/portfolio").data["results"] == []


def test_gate_filter_accounts_for_expiry_and_latest_run(job):
    run, _, user, viewer = job
    c = client(viewer)
    gate(run, user)
    assert c.get("/api/v1/projects/portfolio?gate=pass").data["total"] == 1
    assert c.get("/api/v1/projects/portfolio?gate=fail").data["total"] == 0
    GateEvaluation.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
    assert c.get("/api/v1/projects/portfolio?gate=pass").data["total"] == 0
    assert c.get("/api/v1/projects/portfolio?gate=expired").data["total"] == 1
    new = ScanRun.objects.create(
        project=run.project,
        snapshot=run.snapshot,
        created_by=user,
        idempotency_key="new",
        request_sha256="b" * 64,
        profile={},
        status="queued",
    )
    assert c.get("/api/v1/projects/portfolio?gate=not_evaluated").data["total"] == 1
    gate(new, user, status="fail")
    assert c.get("/api/v1/projects/portfolio?gate=fail").data["total"] == 1
    assert c.get("/api/v1/projects/portfolio?gate=pass").data["total"] == 0


def test_metadata_create_search_and_no_authority_from_team_label(job):
    run, _, user, viewer = job
    OrganizationMembership.objects.create(
        user=user, organization=run.project.organization, role="owner"
    )
    c = client(user)
    payload = {
        "name": "service",
        "organization_id": str(run.project.organization_id),
        "technology_stack": "Python / FastAPI",
        "team_name": "Platform Squad",
    }
    created = c.post("/api/v1/projects", payload, format="json")
    assert created.status_code == 201 and created.data["team_name"] == "Platform Squad"
    p = Project.objects.get(id=created.data["id"])
    assert p.technology_stack == "Python / FastAPI"
    assert list(Membership.objects.filter(project=p).values_list("role", flat=True)) == ["owner"]
    for search in ["FastAPI", "Platform", str(p.id)]:
        rows = c.get("/api/v1/projects/portfolio", {"q": search}).data["results"]
        assert [r["project"]["id"] for r in rows] == [p.id]
        assert rows[0]["owners"] == [user.username]
        assert rows[0]["gate_status"] == "not_evaluated" and rows[0]["scan"] is None
    assert client(viewer).post("/api/v1/projects", payload, format="json").status_code == 403
    assert (
        c.post(
            "/api/v1/projects", {**payload, "technology_stack": "a" * 201}, format="json"
        ).status_code
        == 400
    )


def test_filter_before_pagination_and_invalid_queries(job):
    run, _, user, viewer = job
    # More than one page of accessible projects with no runs, not real runtime evidence.
    for i in range(22):
        p = Project.objects.create(organization=run.project.organization, name="ordinary " + str(i))
        Membership.objects.create(project=p, user=viewer, role="viewer")
    gate(run, user, "fail")
    c = client(viewer)
    first = c.get("/api/v1/projects/portfolio").data
    assert first["total"] == 23 and len(first["results"]) == 20 and first["next_page"] == 2
    second = c.get("/api/v1/projects/portfolio?page=2").data
    assert len(second["results"]) == 3 and second["next_page"] is None
    assert c.get("/api/v1/projects/portfolio?gate=fail").data["total"] == 1
    for query in ["page=-1", "page=bad", "gate=PASSED", "q=" + "x" * 201]:
        assert c.get("/api/v1/projects/portfolio?" + query).status_code == 400
