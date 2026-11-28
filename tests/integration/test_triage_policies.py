"""Policy inheritance, version conflicts and idempotent escalation with project authorization."""

# ruff: noqa: F811
from copy import deepcopy
from datetime import timedelta

import pytest
from core import execution
from core.models import (
    Finding,
    FindingAssessment,
    FindingNotification,
    Membership,
    OrganizationMembership,
)
from core.triage_policies import DEFAULT, escalate
from django.utils import timezone
from rest_framework.test import APIClient

from tests.integration.test_execution import job  # noqa:F401
from tests.unit.test_semgrep import report, result

pytestmark = pytest.mark.django_db


def prepare(job):
    run, lease, actor, viewer = job
    execution.store_report(lease["attempt_id"], report([result()]))
    execution.finalize(lease["attempt_id"], {"exit_code": 0, "outcome": "completed"})
    return run, Finding.objects.get(), actor, viewer


def test_policy_inheritance_and_project_override_are_versioned(job):
    run, finding, actor, viewer = prepare(job)
    client = APIClient()
    client.force_authenticate(actor)
    organization = run.project.organization_id
    OrganizationMembership.objects.create(organization_id=organization, user=actor, role="owner")
    org_url = f"/api/v1/organizations/{organization}/triage-policy"
    policy = deepcopy(DEFAULT)
    policy["severity"]["high"] = 81
    policy["sla_days"]["high"] = 3
    assert (
        client.post(
            org_url,
            {"data": policy, "expected_revision": 0, "reason": "Organization policy"},
            format="json",
        ).status_code
        == 201
    )
    enriched = client.get(f"/api/v1/findings/{finding.id}/enrichment").data
    assert enriched["priority"]["score"] == 81
    assert enriched["suggested_sla_days"] == 3
    assert enriched["triage_policy"]["scope"] == "organization"
    project_url = f"/api/v1/projects/{run.project_id}/triage-policy"
    Membership.objects.filter(user=actor).update(role="security_analyst")
    policy["severity"]["high"] = 43
    assert (
        client.post(
            project_url,
            {"data": policy, "expected_revision": 0, "reason": "Project exception"},
            format="json",
        ).status_code
        == 201
    )
    assert client.get(f"/api/v1/findings/{finding.id}/enrichment").data["priority"]["score"] == 43
    assert (
        client.post(
            project_url,
            {"data": policy, "expected_revision": 0, "reason": "Stale update"},
            format="json",
        ).status_code
        == 409
    )
    client.force_authenticate(viewer)
    assert (
        client.post(
            project_url,
            {"data": policy, "expected_revision": 1, "reason": "Unauthorized"},
            format="json",
        ).status_code
        == 403
    )


def test_overdue_notifications_are_durable_idempotent_and_private(job):
    run, finding, actor, viewer = prepare(job)
    Membership.objects.filter(user=actor).update(role="security_analyst")
    assessment = FindingAssessment.objects.create(
        finding=finding, assignee=actor, due_at=timezone.now() - timedelta(days=4), revision=1
    )
    assert escalate() == 3  # deadline, day 1 and day 3
    assert escalate() == 0
    assessment.confidence = "high"
    assessment.revision = 2
    assessment.save()
    assert escalate() == 0  # changes to other risk fields do not re-send the same deadline
    client = APIClient()
    client.force_authenticate(viewer)
    assert client.get("/api/v1/notifications").data["results"] == []
    notice = FindingNotification.objects.first()
    assert (
        client.post("/api/v1/notifications", {"id": str(notice.id)}, format="json").status_code
        == 404
    )
    client.force_authenticate(actor)
    assert client.get("/api/v1/notifications").data["unread"] == 3
    assert (
        client.post("/api/v1/notifications", {"id": str(notice.id)}, format="json").status_code
        == 200
    )
    assert client.get("/api/v1/notifications").data["unread"] == 2
    finding.status = "resolved"
    finding.save(update_fields=["status"])
    assert escalate() == 0
    assert not client.get("/api/v1/notifications").data["results"][0]["current"]
