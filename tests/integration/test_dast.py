import json

import pytest
from core.models import AuditEvent, DastRun, Membership
from rest_framework.test import APIClient

from tests.integration.test_execution import job as job

pytestmark = pytest.mark.django_db(transaction=True)


def client(user):
    c = APIClient()
    c.force_authenticate(user)
    return c


@pytest.fixture
def target(job, settings, tmp_path):
    run, _, user, viewer = job
    Membership.objects.create(project=run.project, user=user, role="maintainer")
    Membership.objects.create(project=run.project, user=user, role="security_analyst")
    Membership.objects.create(project=run.project, user=viewer, role="security_approver")
    path = tmp_path / "dast.json"
    path.write_text(
        json.dumps(
            {
                "networks": {
                    "fixture": {
                        "project_id": str(run.project_id),
                        "origin": "http://appsec-target:8080",
                        "network": "appsec-dast-fixture",
                        "target_container": "appsec-dast-target",
                        "isolation": "internal-single-target",
                        "scanners": {
                            "nuclei": {
                                "image": "fixture/nuclei@sha256:" + "a" * 64,
                                "license_reviewed": True,
                            }
                        },
                        "auth": {
                            "bearer": {
                                "type": "bearer",
                                "value": "synthetic-auth-token",
                                "verify_path": "/private",
                                "identity_field": "user",
                                "expected": "fixture",
                            }
                        },
                    }
                }
            }
        )
    )
    path.chmod(0o600)
    settings.DAST_CONFIG_PATH = path
    c = client(user)
    prefix = f"/api/v1/projects/{run.project_id}/dast"
    response = c.post(
        prefix + "/targets",
        {"name": "Approved fixture", "network_ref": "fixture", "auth_ref": "bearer"},
        format="json",
    )
    assert response.status_code == 201, response.data
    return run, user, viewer, c, prefix, response.data["id"]


def test_target_roles_approval_scope_and_no_web_healthcheck(target):
    run, user, viewer, c, prefix, tid = target
    assert (
        c.post(
            prefix + "/targets/" + str(tid) + "/approve",
            {"reason": "I created this target"},
            format="json",
        ).status_code
        == 403
    )
    denied = c.post(
        prefix + "/runs",
        {"target_id": str(tid), "scanner": "nuclei"},
        format="json",
        HTTP_IDEMPOTENCY_KEY="before",
    )
    assert denied.status_code == 400
    # Approval authority is independent from source/scan rights.
    a = client(viewer)
    assert (
        a.post(
            prefix + "/targets/" + str(tid) + "/approve",
            {"reason": "Fixture network approved"},
            format="json",
        ).status_code
        == 200
    )
    assert (
        a.post(
            prefix + "/runs",
            {"target_id": str(tid), "scanner": "nuclei"},
            format="json",
            HTTP_IDEMPOTENCY_KEY="not-scanner",
        ).status_code
        == 403
    )
    assert (
        c.post(
            prefix + "/targets",
            {"name": "SSRF", "network_ref": "http://169.254.169.254"},
            format="json",
        ).status_code
        == 400
    )
    response = c.post(
        prefix + "/runs",
        {"target_id": str(tid), "scanner": "nuclei", "mode": "healthcheck"},
        format="json",
        HTTP_IDEMPOTENCY_KEY="health",
    )
    assert (
        response.status_code == 201
        and response.data["status"] == "queued"
        and response.data["health"] == {}
    )
    assert DastRun.objects.get().profile["mode"] == "healthcheck"
    assert (
        c.post(
            prefix + "/runs",
            {"target_id": str(tid), "scanner": "nuclei", "mode": "healthcheck"},
            format="json",
            HTTP_IDEMPOTENCY_KEY="health",
        ).data["id"]
        == response.data["id"]
    )
    assert (
        c.post(
            prefix + "/runs",
            {"target_id": str(tid), "scanner": "zap"},
            format="json",
            HTTP_IDEMPOTENCY_KEY="unverified",
        ).status_code
        == 400
    )
    assert (
        c.post(
            prefix + "/runs/" + str(response.data["id"]) + "/cancel", {}, format="json"
        ).status_code
        == 200
    )
    assert DastRun.objects.get().status == "cancelled"


@pytest.mark.parametrize(
    "spec",
    [
        {
            "openapi": "3.0.3",
            "paths": {},
            "components": {"schemas": {"remote": {"$ref": "https://outside.invalid/spec"}}},
        },
        {"openapi": "3.0.3", "paths": {"/../admin": {}}},
        {"openapi": "3.0.3", "paths": {}, "servers": [{"url": "http://169.254.169.254"}]},
        {"openapi": "2.0", "paths": {}},
        {"openapi": "3.0.3", "paths": {}, "servers": [None]},
        {"openapi": "3.0.3", "paths": {"/info": {"get": None}}},
        {
            "openapi": "3.1.0",
            "paths": {"/info": {"get": {"servers": [{"url": "https://other.invalid"}]}}},
        },
        {"openapi": "3.1.0", "paths": {"/info": {"servers": [{"url": "https://other.invalid"}]}}},
        {"openapi": "3.1.0", "paths": {f"/{i}": {"get": {}} for i in range(100)}},
        {"openapi": "3.0.3", "paths": {}, "webhooks": {"callback": {}}},
    ],
)
def test_openapi_external_behaviour_rejected_without_network(target, spec):
    _, _, _, c, prefix, _ = target
    response = c.post(
        prefix + "/targets",
        {"name": "Bad spec", "network_ref": "fixture", "openapi": spec},
        format="json",
    )
    assert response.status_code == 400


def test_target_writes_require_csrf_and_audit_atomicity(target, monkeypatch):
    run, user, viewer, c, prefix, _ = target
    browser = APIClient(enforce_csrf_checks=True)
    browser.force_login(user)
    assert (
        browser.post(
            prefix + "/targets", {"name": "No CSRF", "network_ref": "fixture"}, format="json"
        ).status_code
        == 403
    )
    from core.dast_models import DastTarget

    original = DastTarget.objects.count()

    def fail(**kwargs):
        raise RuntimeError("audit offline")

    monkeypatch.setattr(AuditEvent.objects, "create", fail)
    with pytest.raises(RuntimeError, match="audit offline"):
        c.post(prefix + "/targets", {"name": "Atomic", "network_ref": "fixture"}, format="json")
    assert DastTarget.objects.count() == original


def test_openapi_review_displays_actual_allowed_scope(target):
    _, _, _, c, prefix, _ = target
    spec = {
        "openapi": "3.1.0",
        "paths": {
            "/info": {"get": {}, "post": {}},
            "/users/{id}": {"get": {}},
            "/search": {"get": {"parameters": [{"in": "query", "name": "q"}]}},
        },
    }
    response = c.post(
        prefix + "/targets",
        {
            "name": "Mixed API",
            "network_ref": "fixture",
            "openapi": spec,
        },
        format="json",
    )
    assert response.status_code == 201, response.data
    assert response.data["eligible_gets"] == 1
    assert response.data["skipped_operations"] == {
        "unsupported_method": 1,
        "nonliteral_path": 1,
        "requires_input": 1,
    }


def test_https_target_requires_bound_ca_and_allows_only_healthcheck(target, settings):
    from pathlib import Path

    import certifi

    _, _, approver, owner, prefix, _ = target
    config_path = settings.DAST_CONFIG_PATH
    cfg = json.loads(config_path.read_text())
    network = cfg["networks"]["fixture"]
    network["origin"] = "https://appsec-target:8443"
    network["scanners"]["zap"] = network["scanners"]["nuclei"]
    config_path.write_text(json.dumps(cfg))
    body = {"name": "TLS service", "network_ref": "fixture"}
    assert owner.post(prefix + "/targets", body, format="json").status_code == 400
    pem = Path(certifi.where()).read_text().split("-----BEGIN CERTIFICATE-----", 1)[1]
    network["tls_ca_pem"] = (
        "-----BEGIN CERTIFICATE-----"
        + pem.split("-----END CERTIFICATE-----", 1)[0]
        + "-----END CERTIFICATE-----"
    )
    config_path.write_text(json.dumps(cfg))
    created = owner.post(prefix + "/targets", body, format="json")
    assert created.status_code == 201
    tid = str(created.data["id"])
    assert (
        client(approver)
        .post(
            f"{prefix}/targets/{tid}/approve",
            {"reason": "Valid isolated TLS target"},
            format="json",
        )
        .status_code
        == 200
    )
    for mode, engine, expected in [
        ("baseline", "zap", 400),
        ("healthcheck", "nuclei", 400),
        ("healthcheck", "zap", 201),
    ]:
        response = owner.post(
            prefix + "/runs",
            {"target_id": tid, "scanner": engine, "mode": mode},
            format="json",
            HTTP_IDEMPOTENCY_KEY=mode + engine,
        )
        assert response.status_code == expected, response.data


def test_yaml_import_uses_same_project_scope_and_skipped_counts(target):
    from core.dast_models import DastTarget

    _, _, _, c, prefix, _ = target
    body = {
        "name": "Imported YAML",
        "network_ref": "fixture",
        "openapi_yaml": "openapi: 3.1.0\npaths:\n  /info:\n    get:\n      responses:\n        200: {description: Ready}\n    post: {}",
    }
    response = c.post(prefix + "/targets", body, format="json")
    assert response.status_code == 201, response.data
    assert response.data["eligible_gets"] == 1
    assert response.data["skipped_operations"] == {"unsupported_method": 1}
    saved = DastTarget.objects.get(id=response.data["id"]).openapi
    assert saved["paths"]["/info"]["get"]["responses"] == {"200": {"description": "Ready"}}
    for yaml in [
        "openapi: 3.0.3\npaths: {}\npaths: {}",
        "paths: &a {get: *a}",
        "paths: !external {}",
        "openapi: 3.1.0\npaths: [",
        "openapi: 3.0.3\npaths: {}\n---\na: 1",
        "openapi: 3.1.0\npaths: {}\nservers: [{url: 'https://other.invalid'}]",
    ]:
        response = c.post(prefix + "/targets", {**body, "openapi_yaml": yaml}, format="json")
        assert response.status_code == 400, response.data
