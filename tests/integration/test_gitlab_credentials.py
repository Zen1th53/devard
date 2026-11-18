import json
import stat

import pytest
from core.models import AuditEvent, OrganizationMembership, RepositoryConnection

from tests.integration.test_repositories import (
    api,
)
from tests.integration.test_repositories import (
    gitlab_server as gitlab_server,
)
from tests.integration.test_repositories import (
    job as job,
)
from tests.integration.test_repositories import (
    source as source,
)

pytestmark = pytest.mark.django_db(transaction=True)


def payload(s, **changes):
    _, _, _, _, server, _ = s
    return {
        "instance_url": server.url,
        "remote_project_id": 7,
        "token": server.token,
        "allowed_refs": ["main"],
        **changes,
    }


def test_ui_save_verified_private_credential_never_returns_token(source, settings):
    first, user, viewer, c, server, path = source
    endpoint = f"/api/v1/projects/{first.project_id}/repository/credentials"
    from rest_framework.test import APIClient

    settings.AUTH_MODE = "local"
    csrf = APIClient(enforce_csrf_checks=True)
    csrf.force_login(user)
    assert csrf.post(endpoint, payload(source), format="json").status_code == 403
    result = c.post(endpoint, payload(source), format="json")
    assert result.status_code == 200
    assert result.data["connection"]["ready"]
    assert server.token.encode() not in result.content
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    data = json.loads(path.read_text())
    ref = RepositoryConnection.objects.get().secret_ref
    assert data["credentials"][ref]["token"] == server.token
    assert data["credentials"][ref]["platform_project_id"] == str(first.project_id)
    assert AuditEvent.objects.filter(action="repository.credential_saved").count() == 1
    assert api(viewer).post(endpoint, payload(source), format="json").status_code == 403
    assert (
        server.token.encode()
        not in api(viewer).get(f"/api/v1/projects/{first.project_id}/repository").content
    )


def test_new_origin_requires_explicit_org_owner_approval(source):
    first, user, _, c, _, path = source
    path.write_text(json.dumps({"instances": {}, "credentials": {}}))
    endpoint = f"/api/v1/projects/{first.project_id}/repository/credentials"
    assert c.post(endpoint, payload(source), format="json").status_code == 403
    assert (
        c.post(endpoint, payload(source, approve_instance=True), format="json").status_code == 403
    )
    OrganizationMembership.objects.create(
        user=user, organization=first.project.organization, role="owner"
    )
    assert c.post(endpoint, payload(source), format="json").status_code == 403
    result = c.post(endpoint, payload(source, approve_instance=True), format="json")
    assert result.status_code == 200
    instance = next(iter(json.loads(path.read_text())["instances"].values()))
    assert instance["organization_id"] == str(first.project.organization_id)
    assert AuditEvent.objects.filter(action="gitlab.instance_approved").count() == 1


def test_bad_token_input_and_remote_failure_do_not_replace_connection(source):
    first, _, _, c, _, path = source
    endpoint = f"/api/v1/projects/{first.project_id}/repository/credentials"
    before = path.read_bytes()
    old = RepositoryConnection.objects.get()
    for changes in [
        {"token": "bad-token-value"},
        {"token": "token\ninvalid"},
        {"remote_project_id": -1},
        {"instance_url": "https://gitlab.invalid/repository"},
        {"instance_url": "https://[bad"},
        {"allowed_refs": []},
        {"extra": True},
    ]:
        result = c.post(endpoint, payload(source, **changes), format="json")
        assert result.status_code == 400, changes.keys()
        assert path.read_bytes() == before
        old.refresh_from_db()
        assert old.secret_ref == "scoped" and old.revision == 1


def test_provision_db_failure_keeps_original_config(source, monkeypatch):
    first, _, _, c, _, path = source
    before = path.read_bytes()

    def fail(**kwargs):
        raise RuntimeError("audit unavailable")

    monkeypatch.setattr(AuditEvent.objects, "create", fail)
    with pytest.raises(RuntimeError):
        c.post(
            f"/api/v1/projects/{first.project_id}/repository/credentials",
            payload(source),
            format="json",
        )
    assert path.read_bytes() == before
    assert RepositoryConnection.objects.get().secret_ref == "scoped"


def test_db_commit_failure_restores_private_backing(source, monkeypatch):
    from django.db import DatabaseError, connection

    first, _, _, c, _, path = source
    before = path.read_bytes()
    original = connection.commit
    failed = False

    def fail_once():
        nonlocal failed
        if not failed:
            failed = True
            raise DatabaseError("simulated commit failure")
        return original()

    monkeypatch.setattr(connection, "commit", fail_once)
    with pytest.raises(DatabaseError):
        c.post(
            f"/api/v1/projects/{first.project_id}/repository/credentials",
            payload(source),
            format="json",
        )
    assert json.loads(path.read_text()) == json.loads(before)
    assert RepositoryConnection.objects.get().secret_ref == "scoped"
