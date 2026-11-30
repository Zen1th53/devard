import copy
import json

import pytest
from core import trackers
from core.models import AuditEvent, Membership
from core.services import Conflict
from core.tracker_models import FindingIssue, IssueTracker
from django.db import DatabaseError
from rest_framework.exceptions import PermissionDenied
from rest_framework.test import APIRequestFactory, force_authenticate

from tests.integration.test_execution import job as job
from tests.integration.test_triage import finding as finding

pytestmark = pytest.mark.django_db(transaction=True)


def invoke(view, user, id, data=None, **headers):
    request = (
        APIRequestFactory().get("/")
        if data is None
        else APIRequestFactory().post("/", data, format="json", **headers)
    )
    force_authenticate(request, user)
    return view.as_view()(request, id=id)


@pytest.fixture
def tracker(finding, settings, tmp_path, monkeypatch):
    f, analyst, developer, viewer = finding
    Membership.objects.create(project=f.project, user=analyst, role="maintainer")
    source = tmp_path / "gitlab.json"
    source.write_text(
        json.dumps(
            {
                "instances": {
                    "approved": {
                        "url": "https://gitlab.example",
                        "organization_id": str(f.project.organization_id),
                    }
                },
                "credentials": {},
            }
        )
    )
    source.chmod(0o600)
    settings.GITLAB_CONFIG_PATH = source
    secret = tmp_path / "tracker.json"
    value = {
        "platform_project_id": str(f.project_id),
        "instance_id": "approved",
        "project_id": 7,
        "bot_user_id": 21,
        "token": "separate-tracker-api-secret",
    }
    secret.write_text(json.dumps({"bindings": {"tracker-only": value}}))
    secret.chmod(0o600)
    monkeypatch.setenv("APPSEC_TRACKER_CONFIG", str(secret))
    row = IssueTracker.objects.create(
        project=f.project,
        secret_ref="tracker-only",
        issued_by=analyst,
        credential_sha256=trackers.credential_digest(value),
    )
    state = {"issues": [], "posts": [], "raise_after_create": False, "api_scope": True}

    def remote(b, path, method="GET", payload=None, params=None, global_path=False):
        assert b["token"] == value["token"]
        if path == "/user":
            return 200, {"id": 21, "state": "active"}
        if path == "/personal_access_tokens/self":
            return 200, {
                "active": True,
                "revoked": False,
                "scopes": ["api"] if state["api_scope"] else ["read_api"],
                "expires_at": "2099-01-01",
            }
        if path == "":
            return 200, {"id": 7, "issues_enabled": True}
        if path == "/issues" and method == "POST":
            state["posts"].append(copy.deepcopy(payload))
            issue = {
                "iid": 123,
                "state": "opened",
                "author": {"id": 21},
                "web_url": "https://gitlab.example/team/service/-/issues/123",
                "description": payload["description"],
            }
            state["issues"].append(issue)
            if state["raise_after_create"]:
                raise trackers.Unavailable()
            return 201, copy.deepcopy(issue)
        if path == "/issues":
            return 200, copy.deepcopy(state["issues"])
        if path == "/issues/123":
            return 200, copy.deepcopy(state["issues"][0])
        raise AssertionError(path)

    monkeypatch.setattr(trackers, "remote", remote)
    return f, analyst, developer, viewer, row, secret, state


@pytest.mark.parametrize("role", ["analyst", "developer"])
def test_issue_create_is_explicit_minimal_confidential_and_idempotent(tracker, role):
    f, analyst, developer, viewer, row, secret, state = tracker
    actor = analyst if role == "analyst" else developer
    with pytest.raises(PermissionDenied):
        trackers.create_issue(viewer, f.id, "viewer", "Cannot publish")
    response = invoke(trackers.FindingIssues, viewer, f.id)
    assert response.status_code == 200 and response.data["can_manage"] is False
    created = trackers.create_issue(actor, f.id, "one", "Follow up risk in tracker")
    assert created.status == "created" and FindingIssue.objects.get().remote_iid == 123
    assert trackers.create_issue(actor, f.id, "one", "Follow up risk in tracker").id == created.id
    assert len(state["posts"]) == 1
    payload = state["posts"][0]
    assert payload["confidential"] is True and str(f.id) in payload["description"]
    assert (
        f.title not in payload["title"]
        and f.path not in payload["description"]
        and "Follow up risk" not in payload["description"]
    )
    assert "separate-tracker-api-secret" not in json.dumps(response.data, default=str)
    state["issues"][0]["state"] = "closed"
    synced = invoke(trackers.Sync, analyst, FindingIssue.objects.get().id, {})
    assert synced.status_code == 200 and synced.data["state"] == "closed"
    f.refresh_from_db()
    assert f.status == "open"


def test_timeout_after_create_reconciles_by_bot_reference_without_duplicate(tracker):
    f, analyst, developer, viewer, row, secret, state = tracker
    state["raise_after_create"] = True
    attempt = trackers.create_issue(analyst, f.id, "timeout", "Create through tracker")
    assert attempt.status == "unknown" and not FindingIssue.objects.exists()
    repeated = trackers.create_issue(analyst, f.id, "timeout", "Create through tracker")
    assert (
        repeated.status == "created"
        and FindingIssue.objects.count() == 1
        and len(state["posts"]) == 1
    )


def test_lost_local_commit_recovers_from_remote_marker(tracker, monkeypatch):
    f, analyst, developer, viewer, row, secret, state = tracker
    original = AuditEvent.objects.create

    def audit(**kwargs):
        if kwargs.get("action") == "issue.created":
            raise DatabaseError("local commit lost")
        return original(**kwargs)

    monkeypatch.setattr(AuditEvent.objects, "create", audit)
    attempt = trackers.create_issue(analyst, f.id, "lost-local", "Create external follow-up")
    assert (
        attempt.status == "unknown"
        and attempt.code == "local_commit_unconfirmed"
        and not FindingIssue.objects.exists()
    )
    monkeypatch.setattr(AuditEvent.objects, "create", original)
    with pytest.raises(Conflict):
        trackers.create_issue(analyst, f.id, "different-key", "No duplicate allowed")
    assert (
        trackers.create_issue(analyst, f.id, "lost-local", "Create external follow-up").status
        == "created"
    )
    assert len(state["posts"]) == 1


def test_mismatched_private_config_wrong_scope_and_permissions_fail_closed(tracker):
    f, analyst, developer, viewer, row, secret, state = tracker
    value = json.loads(secret.read_text())
    value["bindings"]["tracker-only"]["token"] = "changed-uncommitted-token"
    secret.write_text(json.dumps(value))
    with pytest.raises(trackers.Unavailable):
        trackers.create_issue(analyst, f.id, "bad-binding", "Do not publish")
    assert not state["posts"]
    assert invoke(trackers.TrackerSettings, viewer, f.project_id).data["bindings"] == []
    assert (
        invoke(
            trackers.Credential,
            viewer,
            f.project_id,
            {
                "instance_id": "approved",
                "remote_project_id": 7,
                "token": "separate-tracker-api-secret",
            },
        ).status_code
        == 403
    )
    state["api_scope"] = False
    response = invoke(
        trackers.Credential,
        analyst,
        f.project_id,
        {"instance_id": "approved", "remote_project_id": 7, "token": "separate-tracker-api-secret"},
    )
    assert response.status_code == 400
    assert json.loads(secret.read_text()) == value


def test_provision_is_separate_private_and_never_returns_secret(tracker):
    f, analyst, developer, viewer, row, secret, state = tracker
    response = invoke(
        trackers.Credential,
        analyst,
        f.project_id,
        {"instance_id": "approved", "remote_project_id": 7, "token": "separate-tracker-api-secret"},
    )
    assert response.status_code == 200
    assert "separate-tracker-api-secret" not in json.dumps(response.data, default=str)
    assert secret.stat().st_mode & 0o077 == 0
    row.refresh_from_db()
    assert row.secret_ref.startswith("tracker-project-") and row.credential_sha256
    assert trackers.binding(row)["project_id"] == 7
    assert (
        invoke(
            trackers.Credential,
            analyst,
            f.project_id,
            {
                "instance_id": "foreign",
                "remote_project_id": 7,
                "token": "separate-tracker-api-secret",
            },
        ).status_code
        == 400
    )


def test_forged_remote_reference_is_not_adopted_and_unknown_blocks_new_create(tracker):
    f, analyst, developer, viewer, row, secret, state = tracker
    state["raise_after_create"] = True
    attempt = trackers.create_issue(analyst, f.id, "unknown", "Publication outcome test")
    assert attempt.status == "unknown"
    state["issues"][0]["author"]["id"] = 99
    outcome = trackers.create_issue(analyst, f.id, "unknown", "Publication outcome test")
    assert outcome.status == "unknown" and outcome.code == "remote_outcome_unresolved"
    assert not FindingIssue.objects.exists() and len(state["posts"]) == 1
    with pytest.raises(Conflict):
        trackers.create_issue(analyst, f.id, "new-key", "Do not create a duplicate")
    assert len(state["posts"]) == 1


def test_authorized_bot_rotation_preserves_unknown_reference_recovery(tracker):
    f, analyst, developer, viewer, row, secret, state = tracker
    state["raise_after_create"] = True
    attempt = trackers.create_issue(analyst, f.id, "before-rotation", "Rotated bot recovery")
    assert attempt.status == "unknown"
    saved = json.loads(secret.read_text())
    saved["bindings"]["tracker-only"]["bot_user_id"] = 22
    secret.write_text(json.dumps(saved))
    row.credential_sha256 = trackers.credential_digest(saved["bindings"]["tracker-only"])
    row.revision += 1
    row.save(update_fields=["credential_sha256", "revision"])
    result = trackers.create_issue(analyst, f.id, "before-rotation", "Rotated bot recovery")
    assert result.status == "created" and len(state["posts"]) == 1
    assert FindingIssue.objects.get().attempt.binding["bot_user_id"] == 21
