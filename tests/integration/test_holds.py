from datetime import timedelta

import pytest
from core import gates
from core.models import AuditEvent, Membership, SecurityHold
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from tests.integration.test_execution import job as job
from tests.integration.test_gates import complete as complete

pytestmark = pytest.mark.django_db


def client(user, csrf=False):
    c = APIClient(enforce_csrf_checks=csrf)
    c.force_login(user) if csrf else c.force_authenticate(user)
    return c


def approver(run):
    user = get_user_model().objects.create_user(username="approver")
    Membership.objects.create(project=run.project, user=user, role="security_approver")
    return user


def payload(**extra):
    return {
        "reason": "Security investigation",
        "expires_at": (timezone.now() + timedelta(hours=2)).isoformat(),
        **extra,
    }


def test_hold_requires_security_authority_and_csrf(complete, settings):
    run, developer, viewer = complete
    user = approver(run)
    endpoint = f"/api/v1/projects/{run.project_id}/security-holds"
    Membership.objects.create(project=run.project, user=developer, role="owner")
    assert client(developer).post(endpoint, payload(), format="json").status_code == 403
    assert client(viewer).post(endpoint, payload(), format="json").status_code == 403
    assert client(user, True).post(endpoint, payload(), format="json").status_code == 403
    stranger = get_user_model().objects.create_user(username="stranger", is_superuser=True)
    assert client(stranger).get(endpoint).status_code == 404
    assert (
        client(user)
        .post(
            endpoint,
            payload(expires_at=(timezone.now() + timedelta(days=8)).isoformat()),
            format="json",
        )
        .status_code
        == 400
    )
    assert client(user).post(endpoint, payload(extra=True), format="json").status_code == 400
    assert not SecurityHold.objects.exists()


def test_hold_release_does_not_revive_historical_pass_and_scope(complete):
    run, developer, viewer = complete
    # Lower fixture severity: gate logic only; real scanner evidence is E2E.
    run.jobs.get(scanner="semgrep").attempts.first().observation_set.update(severity="low")
    before = gates.evaluate(developer, run.id)
    assert before.status == "pass"
    user = approver(run)
    c = client(user)
    endpoint = f"/api/v1/projects/{run.project_id}/security-holds"
    response = c.post(endpoint, payload(), format="json")
    assert response.status_code == 201
    hold_id = response.data["id"]
    view = gates.metadata(before)
    assert view["status"] == "fail" and view["invalidation_reason"] == "security_hold"
    assert len(view["active_holds"]) == 1
    portfolio = client(viewer).get("/api/v1/projects/portfolio?gate=fail").data
    assert str(run.project_id) in [str(r["project"]["id"]) for r in portfolio["results"]]
    assert client(viewer).get("/api/v1/projects/portfolio?gate=pass").data["total"] == 0
    during = gates.evaluate(developer, run.id)
    assert during.status == "fail" and any(r["code"] == "security_hold" for r in during.reasons)
    release = endpoint + f"/{hold_id}/release"
    assert (
        client(developer).post(release, {"reason": "Not authorized"}, format="json").status_code
        == 403
    )
    assert c.post(release, {"reason": "Investigation completed"}, format="json").status_code == 200
    assert c.post(release, {"reason": "Idempotent release"}, format="json").status_code == 200
    assert gates.metadata(before)["status"] == "expired"
    assert gates.metadata(before)["invalidation_reason"] == "security_context_changed"
    before.refresh_from_db()
    assert before.status == "pass"
    run.project.refresh_from_db()
    assert run.project.security_revision == 2
    assert AuditEvent.objects.filter(action="gate.hold_released").count() == 1
    assert client(viewer).get(endpoint).data["can_manage"] is False
    scoped = c.post(endpoint, payload(mr_iid=19), format="json")
    from core.holds import active

    assert not active(run.project_id).exists()
    assert active(run.project_id, 19).count() == 1 and not active(run.project_id, 20).exists()
    assert scoped.status_code == 201


def test_audit_failure_rolls_back_hold_and_security_revision(complete, monkeypatch):
    run, _, _ = complete
    user = approver(run)

    def unavailable(**kwargs):
        raise RuntimeError("audit offline")

    monkeypatch.setattr(AuditEvent.objects, "create", unavailable)
    with pytest.raises(RuntimeError, match="audit offline"):
        client(user).post(
            f"/api/v1/projects/{run.project_id}/security-holds", payload(), format="json"
        )
    assert not SecurityHold.objects.exists()
    run.project.refresh_from_db()
    assert run.project.security_revision == 0
