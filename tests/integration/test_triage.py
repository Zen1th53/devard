import json
from pathlib import Path

import pytest
from core import execution
from core.models import AuditEvent, Finding, Membership, TriageDecision
from core.triage import decide
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from tests.integration.test_execution import job as job
from tests.unit.test_semgrep import report, result

pytestmark = pytest.mark.django_db


@pytest.fixture
def finding(job):
    run, leased, user, viewer = job
    execution.store_report(leased["attempt_id"], report([result()]))
    execution.finalize(leased["attempt_id"], {"exit_code": 0, "outcome": "completed"})
    analyst = get_user_model().objects.create_user(username="analyst")
    Membership.objects.create(project=run.project, user=analyst, role="security_analyst")
    return Finding.objects.get(), analyst, user, viewer


def api(user):
    client = APIClient()
    client.force_authenticate(user)
    return client


def test_lifecycle_classification_reason_and_audit_are_atomic(finding):
    f, analyst, _, _ = finding
    endpoint = f"/api/v1/findings/{f.id}/triage"
    client = api(analyst)
    for revision, status in enumerate(["confirmed", "in_progress", "resolved", "reopened"]):
        response = client.post(
            endpoint,
            {
                "status": status,
                "disposition": "active",
                "reason": "Manual review",
                "expected_revision": revision,
            },
            format="json",
        )
        assert response.status_code == 201
        assert response.data["revision"] == revision + 1
    for revision, disposition in [(4, "false_positive"), (5, "active")]:
        assert (
            client.post(
                endpoint,
                {
                    "status": "reopened",
                    "disposition": disposition,
                    "reason": "Classification reviewed",
                    "expected_revision": revision,
                },
                format="json",
            ).status_code
            == 201
        )
    f.refresh_from_db()
    assert (f.status, f.disposition, f.triage_revision) == ("reopened", "active", 6)
    assert TriageDecision.objects.count() == 6
    assert AuditEvent.objects.filter(action="finding.triaged").count() == 6
    history = client.get(endpoint)
    assert [d["revision"] for d in history.data["results"]] == [6, 5, 4, 3, 2, 1]
    assert history.data["results"][0]["actor"] == "analyst"
    from jsonschema import Draft202012Validator, FormatChecker

    contract = json.loads(Path("packages/contracts/openapi.json").read_text())
    Draft202012Validator(
        {"$ref": "#/components/schemas/TriageHistory", "components": contract["components"]},
        format_checker=FormatChecker(),
    ).validate(json.loads(history.content))


def test_permissions_no_owner_or_superuser_bypass(finding):
    f, analyst, developer, viewer = finding
    endpoint = f"/api/v1/findings/{f.id}/triage"
    for role in ["viewer", "developer", "maintainer", "owner", "security_approver"]:
        user = get_user_model().objects.create_user(username="role-" + role)
        Membership.objects.create(project=f.project, user=user, role=role)
        client = api(user)
        assert client.get(endpoint).status_code == 200
        assert client.get(f"/api/v1/findings/{f.id}").data["can_triage"] is False
        assert (
            client.post(
                endpoint,
                {
                    "status": "confirmed",
                    "disposition": "active",
                    "reason": "Review",
                    "expected_revision": 0,
                },
                format="json",
            ).status_code
            == 403
        )
    admin = get_user_model().objects.create_user(username="admin", is_superuser=True)
    assert api(admin).get(endpoint).status_code == 404
    assert (
        api(admin)
        .post(
            endpoint,
            {
                "status": "confirmed",
                "disposition": "active",
                "reason": "Review",
                "expected_revision": 0,
            },
            format="json",
        )
        .status_code
        == 404
    )
    assert not TriageDecision.objects.exists()


def test_stale_revision_invalid_transitions_and_input_are_rejected(finding):
    f, analyst, _, _ = finding
    endpoint = f"/api/v1/findings/{f.id}/triage"
    client = api(analyst)
    payload = {
        "status": "confirmed",
        "disposition": "active",
        "reason": "Review",
        "expected_revision": 0,
    }
    assert client.post(endpoint, payload, format="json").status_code == 201
    assert (
        client.post(endpoint, {**payload, "status": "resolved"}, format="json").status_code == 409
    )
    for changes in [
        {"reason": "  "},
        {"status": "open"},
        {"disposition": "accepted_risk"},
        {"extra": True},
    ]:
        assert (
            client.post(
                endpoint, {**payload, "expected_revision": 1, **changes}, format="json"
            ).status_code
            == 400
        )
    assert TriageDecision.objects.count() == 1
    assert client.get(endpoint + "?before=bad").status_code == 400
    assert client.get(endpoint + "?before=1").data["results"] == []


def test_new_observation_does_not_silently_clear_manual_decision(finding, monkeypatch):
    f, analyst, _, _ = finding
    decide(
        analyst, f.id, "resolved", "active", "Manually fixed, awaiting comparable verification", 0
    )
    # Repeated observations must preserve manual status; no branch lineage is inferred from ZIP.
    from core.services import create_run

    first = f.occurrence_set.get().snapshot
    run, _ = create_run(analyst, f.project_id, first.id, "repeat-after-triage")
    leased = execution.lease("another-runner")
    execution.store_report(leased["attempt_id"], report([result()]))
    execution.finalize(leased["attempt_id"], {"exit_code": 0, "outcome": "completed"})
    f.refresh_from_db()
    assert f.status == "resolved" and f.triage_revision == 1
    assert f.occurrence_set.count() == 2
    assert TriageDecision.objects.count() == 1


@pytest.mark.django_db(transaction=True)
def test_concurrent_analysts_cannot_overwrite_a_decision(finding):
    from concurrent.futures import ThreadPoolExecutor

    from core.services import Conflict
    from django.db import connections

    f, analyst, _, _ = finding
    other = get_user_model().objects.create_user(username="analyst-two")
    Membership.objects.create(project=f.project, user=other, role="security_analyst")

    def change(actor):
        try:
            decide(actor, f.id, "confirmed", "active", "Independent review", 0)
            return 201
        except Conflict:
            return 409
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = list(pool.map(change, [analyst, other]))
    assert sorted(statuses) == [201, 409]
    assert TriageDecision.objects.count() == 1
    assert AuditEvent.objects.filter(action="finding.triaged").count() == 1
