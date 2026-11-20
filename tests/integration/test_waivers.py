from datetime import timedelta
from unittest.mock import patch

import pytest
from core import waivers
from core.models import AuditEvent, Membership, Occurrence, SourceSnapshot
from core.waiver_models import RiskWaiver
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIRequestFactory, force_authenticate

from tests.integration.test_execution import job as job
from tests.integration.test_triage import finding as finding

pytestmark = pytest.mark.django_db


def invoke(view, actor, id, data=None):
    factory = APIRequestFactory()
    request = factory.get("/") if data is None else factory.post("/", data, format="json")
    force_authenticate(request, actor)
    return view.as_view()(request, id=id)


@pytest.fixture
def context(finding):
    f, analyst, developer, viewer = finding
    approver = get_user_model().objects.create_user(username="independent-reviewer")
    Membership.objects.create(project=f.project, user=approver, role="security_approver")
    snapshot = Occurrence.objects.get(finding=f).snapshot
    payload = {
        "snapshot_id": str(snapshot.id),
        "rationale": "Business need until upstream patch",
        "compensating_controls": "Network and application access are restricted",
        "expires_at": (timezone.now() + timedelta(days=2)).isoformat(),
    }
    return f, developer, viewer, approver, snapshot, payload


def request(context):
    f, developer, _, _, _, payload = context
    response = invoke(waivers.FindingWaivers, developer, f.id, payload)
    assert response.status_code == 201, response.data
    return RiskWaiver.objects.get(id=response.data["id"])


def test_independent_decision_lifecycle_scope_and_audit(context):
    f, developer, viewer, approver, snapshot, payload = context
    assert invoke(waivers.FindingWaivers, viewer, f.id, payload).status_code == 403
    row = request(context)
    assert invoke(waivers.FindingWaivers, developer, f.id, payload).status_code == 409
    decision = {
        "decision": "approve",
        "reason": "Controls reviewed independently",
        "expected_revision": 0,
    }
    assert invoke(waivers.Decision, developer, row.id, decision).status_code == 403
    Membership.objects.create(project=f.project, user=developer, role="security_approver")
    assert invoke(waivers.Decision, developer, row.id, decision).status_code == 403
    approved = invoke(waivers.Decision, approver, row.id, decision)
    assert approved.status_code == 200 and approved.data["effective"] is True
    assert invoke(waivers.Decision, approver, row.id, decision).status_code == 409
    f.project.refresh_from_db()
    assert f.project.security_revision == 1
    assert (
        invoke(
            waivers.Revoke,
            approver,
            row.id,
            {"reason": "Controls no longer sufficient", "expected_revision": 0},
        ).status_code
        == 409
    )
    revoked = invoke(
        waivers.Revoke,
        approver,
        row.id,
        {"reason": "Controls no longer sufficient", "expected_revision": 1},
    )
    assert revoked.status_code == 200 and revoked.data["effective"] is False
    f.project.refresh_from_db()
    assert f.project.security_revision == 2
    assert list(
        AuditEvent.objects.filter(resource_id=row.id)
        .order_by("created_at")
        .values_list("action", flat=True)
    ) == ["waiver.requested", "waiver.approved", "waiver.revoked"]
    history = invoke(waivers.FindingWaivers, viewer, f.id)
    assert (
        history.status_code == 200
        and history.data["can_request"] is False
        and history.data["can_approve"] is False
    )
    assert history.data["snapshots"][0]["id"] == snapshot.id
    outsider = get_user_model().objects.create_user(username="unrelated-admin", is_superuser=True)
    assert invoke(waivers.FindingWaivers, outsider, f.id).status_code == 404
    assert invoke(waivers.Decision, outsider, row.id, decision).status_code == 404


def test_expiry_unknown_secret_and_wrong_snapshot_do_not_approve(context):
    f, developer, viewer, approver, snapshot, payload = context
    too_late = {**payload, "expires_at": (timezone.now() + timedelta(days=31)).isoformat()}
    assert invoke(waivers.FindingWaivers, developer, f.id, too_late).status_code == 400
    wrong = SourceSnapshot.objects.create(
        project=f.project,
        archive_sha256="b" * 64,
        object_key="none",
        manifest=[],
        uploaded_by=developer,
    )
    assert (
        invoke(
            waivers.FindingWaivers, developer, f.id, {**payload, "snapshot_id": str(wrong.id)}
        ).status_code
        == 400
    )
    occurrence = Occurrence.objects.get(finding=f)
    occurrence.observation.severity = "unknown"
    occurrence.observation.save(update_fields=["severity"])
    assert invoke(waivers.FindingWaivers, developer, f.id, payload).status_code == 400
    occurrence.observation.severity = "critical"
    occurrence.observation.save(update_fields=["severity"])
    occurrence.observation.attempt.job.scanner = "gitleaks"
    occurrence.observation.attempt.job.save(update_fields=["scanner"])
    assert invoke(waivers.FindingWaivers, developer, f.id, payload).status_code == 400
    assert not RiskWaiver.objects.exists()


def test_capture_same_source_replay_expiry_revocation_and_role_revocation(context):
    f, developer, _, approver, snapshot, _ = context
    row = request(context)
    waivers.decide(approver, row.id, "approve", "Independently reviewed", 0)
    items = [{"finding_id": str(f.id), "severity": "high", "scanner": "semgrep"}]
    now = timezone.now()
    evidence = waivers.capture(f.project_id, snapshot.origin, snapshot.archive_sha256, items, now)
    inputs = {
        "source": snapshot.origin,
        "archive_sha256": snapshot.archive_sha256,
        "evaluated_at": now.isoformat(),
        "risk_waivers": evidence,
    }
    policy = {"waiver_mode": waivers.MODE}
    assert len(evidence) == 1 and waivers.applicable(items[0], inputs, policy)["id"] == str(row.id)
    assert waivers.live_validity(inputs)
    assert waivers.applicable(items[0], inputs, {}) is None
    assert waivers.applicable({**items[0], "scanner": "gitleaks"}, inputs, policy) is None
    assert waivers.applicable({**items[0], "severity": "unknown"}, inputs, policy) is None
    assert waivers.applicable(items[0], {**inputs, "archive_sha256": "b" * 64}, policy) is None
    Membership.objects.filter(project=f.project, user=approver).delete()
    assert not waivers.live_validity(inputs)
    # Saved decisions still replay exactly after the reviewer loses current authority.
    assert waivers.applicable(items[0], inputs, policy) is not None
    Membership.objects.create(project=f.project, user=approver, role="security_approver")
    with patch("core.waivers.timezone.now", return_value=row.expires_at + timedelta(seconds=1)):
        assert not waivers.live_validity(inputs)
        assert (
            waivers.capture(
                f.project_id,
                snapshot.origin,
                snapshot.archive_sha256,
                items,
                waivers.timezone.now(),
            )
            == []
        )
    waivers.revoke(approver, row.id, "Compensating control removed", 1)
    assert (
        not waivers.live_validity(inputs)
        and waivers.applicable(items[0], inputs, policy) is not None
    )


def test_gitlab_context_does_not_cross_commit_ref_repository():
    source = {
        "kind": "gitlab",
        "instance_url": "https://gitlab.example",
        "remote_project_id": 1,
        "repository_path": "team/service",
        "ref": "feature/one",
        "commit_sha": "a" * 40,
        "tree_sha": "b" * 40,
    }
    same = waivers.context_fingerprint(source, "c" * 64)
    assert same == waivers.context_fingerprint(source, "d" * 64)
    for change in [
        {"commit_sha": "e" * 40},
        {"ref": "feature/two"},
        {"remote_project_id": 2},
        {"instance_url": "https://other.example"},
        {"ref_type": "tag"},
    ]:
        assert same != waivers.context_fingerprint({**source, **change}, "c" * 64)


def test_audit_failure_rolls_back_decision_and_security_revision(context, monkeypatch):
    f, developer, viewer, approver, snapshot, payload = context
    row = request(context)

    def unavailable(**kwargs):
        raise RuntimeError("audit unavailable")

    monkeypatch.setattr(AuditEvent.objects, "create", unavailable)
    with pytest.raises(RuntimeError, match="audit unavailable"):
        waivers.decide(approver, row.id, "approve", "Independent approval", 0)
    row.refresh_from_db()
    f.project.refresh_from_db()
    assert row.status == "requested" and row.revision == 0 and f.project.security_revision == 0


def test_pending_expiry_allows_new_request_and_session_writes_require_csrf(context, settings):
    from django.urls import path
    from rest_framework.test import APIClient

    global urlpatterns
    urlpatterns = [path("findings/<uuid:id>/waivers", waivers.FindingWaivers.as_view())]
    settings.ROOT_URLCONF = __name__
    settings.AUTH_MODE = "local"
    f, developer, _, _, _, payload = context
    csrf = APIClient(enforce_csrf_checks=True)
    csrf.force_login(developer)
    assert csrf.post(f"/findings/{f.id}/waivers", payload, format="json").status_code == 403
    assert not RiskWaiver.objects.exists()
    row = request(context)
    RiskWaiver.objects.filter(id=row.id).update(expires_at=timezone.now() - timedelta(seconds=1))
    response = invoke(waivers.FindingWaivers, developer, f.id, payload)
    assert response.status_code == 201 and RiskWaiver.objects.count() == 2
