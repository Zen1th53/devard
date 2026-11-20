import json

import pytest
from core import gitlab, merge_broker
from core.models import ReleasePublication, SecurityHold
from django.utils import timezone

from tests.gitlab_fixture import gitlab_server as gitlab_server
from tests.integration.test_ci_oidc import identity as identity
from tests.integration.test_execution import job as job
from tests.integration.test_gitlab_release import seed_gate
from tests.integration.test_gitlab_release import tag_identity as tag_identity
from tests.integration.test_repositories import api
from tests.integration.test_repositories import source as source

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture
def publisher(tag_identity, monkeypatch, tmp_path):
    check = seed_gate(tag_identity)
    source = tag_identity[0]
    project = source[0].project
    payload = {
        "tag": "v1.0.0",
        "commit_sha": check.context["commit_sha"],
        "pipeline_id": 101,
        "expected_gate_id": str(check.gate_id),
    }
    config = {
        "instance_id": "fixture",
        "project_id": 7,
        "bot_user_id": 38,
        "token": "test-separate-release-token",
        "allowed_tags": ["v*"],
    }
    path = tmp_path / "publisher.json"
    path.write_text(json.dumps({"bindings": {str(project.id): config}}))
    path.chmod(0o600)
    monkeypatch.setenv("APPSEC_GITLAB_RELEASE_CONFIG", str(path))
    monkeypatch.setenv("APPSEC_TRACKER_CONFIG", str(tmp_path / "tracker.json"))
    token = {
        "id": 33,
        "user_id": 38,
        "active": True,
        "revoked": False,
        "scopes": ["api"],
        "access_level": 40,
    }
    rules = [{"name": "v*", "create_access_levels": [{"access_level": 40}]}]
    data = tag_identity[5]
    data["/protected_tags?per_page=100&page=1"] = rules
    writes = []
    releases = {}
    behavior = {"lost": False}

    def remote(b, path, method="GET", payload=None, global_path=False):
        if path in {"/personal_access_tokens/self", "/access_tokens/33"}:
            return 200, token
        if path == "/releases" and method == "POST":
            assert b["token"] == config["token"]
            assert set(payload) == {"name", "tag_name", "description"}
            writes.append(dict(payload))
            obj = {**payload, "author": {"id": 38}, "commit": {"id": check.context["commit_sha"]}}
            releases[payload["tag_name"]] = obj
            if behavior["lost"]:
                raise gitlab.FetchError("response_lost")
            return 201, obj
        if path == "/releases/v1.0.0" and method == "GET":
            return (200, releases["v1.0.0"]) if releases else (404, {})
        raise AssertionError(path)

    monkeypatch.setattr(merge_broker, "remote", remote)
    return source, payload, writes, behavior, releases, token, rules


def submit(publisher, key="candidate", **changes):
    source, payload, *_ = publisher
    return source[3].post(
        f"/api/v1/projects/{source[0].project_id}/release-publications",
        {**payload, **changes},
        format="json",
        HTTP_IDEMPOTENCY_KEY=key,
    )


def test_publish_requires_privilege_exact_evidence_and_is_idempotent(publisher):
    source, payload, writes, *_ = publisher
    path = f"/api/v1/projects/{source[0].project_id}/release-publications"
    assert (
        api(source[2])
        .post(path, payload, format="json", HTTP_IDEMPOTENCY_KEY="forbidden")
        .status_code
        == 403
    )
    assert submit(publisher, key="moved", commit_sha="d" * 40).status_code == 409
    assert not writes
    result = submit(publisher)
    assert result.status_code == 200 and result.data["status"] == "published", result.data
    assert submit(publisher).data["id"] == result.data["id"]
    assert submit(publisher, key="new-key").status_code == 409
    assert len(writes) == 1
    assert "token" not in json.dumps(source[3].get(path).data, default=str).lower()


@pytest.mark.parametrize(
    "cause,code",
    [
        ("hold", "security_hold"),
        ("rights", "publisher_tag_permission_missing"),
        ("scope", "publisher_identity_invalid"),
        ("gate", "release_gate_changed"),
    ],
)
def test_publication_denies_without_sending(publisher, cause, code):
    from datetime import timedelta

    source, payload, writes, _, _, token, rules = publisher
    if cause == "hold":
        SecurityHold.objects.create(
            project=source[0].project,
            created_by=source[1],
            reason="Release review",
            expires_at=timezone.now() + timedelta(hours=1),
        )
    elif cause == "rights":
        rules[0]["create_access_levels"] = [{"user_id": 81, "access_level": 40}]
    elif cause == "scope":
        token["scopes"] = ["read_api"]
    else:
        import uuid

        payload["expected_gate_id"] = str(uuid.uuid4())
    result = submit(publisher)
    assert result.status_code == 409 and result.data["code"] == code, result.data
    assert not writes


@pytest.mark.parametrize("changed_author", [False, True])
def test_unknown_outcome_reconciles_exact_author_sha_without_a_second_post(
    publisher, changed_author
):
    source, _, writes, behavior, releases, *_ = publisher
    behavior["lost"] = True
    result = submit(publisher)
    assert result.status_code == 202 and result.data["status"] == "unknown"
    row = ReleasePublication.objects.get()
    assert submit(publisher).status_code == 202
    if changed_author:
        releases[row.tag]["author"]["id"] += 1
    response = source[3].post(
        f"/api/v1/projects/{row.project_id}/release-publications/{row.id}/reconcile",
        {},
        format="json",
    )
    assert response.data["status"] == ("conflict" if changed_author else "published")
    assert len(writes) == 1
