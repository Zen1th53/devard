import copy

import pytest
from core.environment_models import Environment, EnvironmentRequest
from core.models import Membership
from django.contrib.auth import get_user_model

from tests.integration.test_dast import client
from tests.integration.test_environments import check_body, job, queue_and_lease, target  # noqa: F401,F811
from tests.integration.test_environments import setup as setup

pytestmark = pytest.mark.django_db(transaction=True)


def test_request_without_infrastructure_and_independent_scope_before_probing(setup):
    s = setup
    url = f"/api/v1/projects/{s['run'].project_id}/environment-requests"
    payload = {
        "name": "User staging request",
        "origin": "http://staging.corp.internal:8080",
        "ownership": "Owned by the project team; ticket SEC-1",
        "allowed_modes": ["baseline", "healthcheck"],
    }
    result = s["owner"].post(url, payload, format="json")
    assert result.status_code == 201, result.data
    rid = result.data["id"]
    assert result.data["environment_id"] is None
    row = EnvironmentRequest.objects.get(id=rid)
    assert row.status == "pending"
    reviewer = client(s["approver"])
    assert any(
        x["id"] == rid for x in reviewer.get("/api/v1/environment-review-requests").data["results"]
    )
    template = copy.deepcopy(s["template"])
    template["mode"] = "existing"
    template["configuration"].update(allowed_cidrs=["10.42.0.0/16"], allowed_images=[])
    policy = s["owner"].post(s["ep"] + "/templates", template, format="json")
    assert policy.status_code == 201
    decision = {
        "action": "assign",
        "revision": 1,
        "reason": "Verified ownership and allowed destination",
        "runner_id": str(s["runner"].id),
        "template_id": policy.data["id"],
    }
    # The requester cannot bypass review, even if granted a reviewer role.
    Membership.objects.get_or_create(
        user=s["user"], project=s["run"].project, role="security_approver"
    )
    assert (
        s["owner"].post(url + "/" + rid + "/decision", decision, format="json").status_code == 403
    )
    assigned = reviewer.post(url + "/" + rid + "/decision", decision, format="json")
    assert assigned.status_code == 200, assigned.data
    eid = assigned.data["environment_id"]
    env = Environment.objects.get(target_id=eid)
    from core.environments import is_ready, scope_approved

    assert scope_approved(env)
    assert not is_ready(env.target)
    assert reviewer.post(url + "/" + rid + "/decision", decision, format="json").status_code == 409
    sc = {**s, "id": eid}
    callback, operation, lease = queue_and_lease(sc)
    body = check_body(sc)
    body["binding"]["connection"] = {
        "mode": "existing",
        "gateway_host": "appsec-target",
        "gateway_port": 8080,
        "allowed_cidrs": ["10.42.0.0/16"],
    }
    body["binding"]["gateway_egress_network"] = "appsec-env-egress-" + eid.replace("-", "")
    assert callback.post(operation + "/complete", body, format="json").status_code == 200
    env.refresh_from_db()
    assert is_ready(env.target)
    # A scope change invalidates both network permission and scan readiness.
    updated = s["owner"].put(
        s["ep"] + "/" + eid,
        {"revision": 1, "reason": "Changed destination", "origin": "https://other.corp.internal"},
        format="json",
    )
    assert updated.status_code == 200, updated.data
    assert (
        s["owner"]
        .post(s["ep"] + "/" + eid + "/operations", {"kind": "check"}, format="json")
        .status_code
        == 403
    )


def test_request_rejection_and_scope_isolation(setup):
    s = setup
    url = f"/api/v1/projects/{s['run'].project_id}/environment-requests"
    payload = {
        "name": "Rejected request",
        "origin": "https://example.internal",
        "ownership": "Team owns application",
        "allowed_modes": ["baseline"],
    }
    for extra in [{"runner_id": str(s["runner"].id)}, {"template_id": "invented"}]:
        assert s["owner"].post(url, {**payload, **extra}, format="json").status_code == 400
    created = s["owner"].post(url, payload, format="json")
    assert created.status_code == 201
    rid = created.data["id"]
    foreign = get_user_model().objects.create_user(username="foreign-request-reviewer")
    assert client(foreign).get(url).status_code == 404
    result = client(s["approver"]).post(
        url + "/" + rid + "/decision",
        {"action": "reject", "revision": 1, "reason": "Ownership not established"},
        format="json",
    )
    assert result.status_code == 200
    assert result.data["status"] == "rejected" and result.data["environment_id"] is None
    assert result.data["history"][-1]["reason"] == "Ownership not established"


def test_approver_boundaries_preserve_scenario_and_auto_route_project_runner(setup):
    s = setup
    url = f"/api/v1/projects/{s['run'].project_id}/environment-requests"
    spec = {
        "openapi": "3.1.0",
        "paths": {"/api/orders": {"post": {}}},
        "x-asoc-workflow": {
            "version": 1,
            "variables": {},
            "steps": [
                {
                    "name": "Create order",
                    "method": "POST",
                    "path": "/api/orders",
                    "body": {"test": True},
                }
            ],
        },
    }
    request = {
        "name": "Orders",
        "origin": "http://staging.corp.internal:8080",
        "ownership": "Our QA service",
        "allowed_modes": ["workflow", "healthcheck"],
        "scanners": ["zap"],
        "openapi": spec,
    }
    created = s["owner"].post(url, request, format="json")
    assert created.status_code == 201, created.data
    template = copy.deepcopy(s["template"])
    template["mode"] = "existing"
    template["configuration"].update(allowed_cidrs=["10.42.0.0/16"], allowed_images=[])
    policy = s["owner"].post(s["ep"] + "/templates", template, format="json").data["id"]
    ep = url + "/" + created.data["id"] + "/decision"
    reviewer = client(s["approver"])
    decision = {
        "action": "assign",
        "revision": 1,
        "reason": "QA ownership verified",
        "template_id": policy,
        "allowed_cidrs": ["10.42.2.0/24"],
        "target_scope": {"methods": ["GET"], "allow_paths": ["/*"], "deny_paths": ["/api/admin/*"]},
    }
    assert reviewer.post(ep, decision, format="json").status_code == 400
    assert EnvironmentRequest.objects.get(id=created.data["id"]).status == "pending"
    decision["target_scope"]["methods"].append("POST")
    assert reviewer.post(ep, {**decision, "openapi": {}}, format="json").status_code == 400
    assert (
        reviewer.post(
            ep, {**decision, "allowed_cidrs": ["10.99.0.0/16"]}, format="json"
        ).status_code
        == 400
    )
    result = reviewer.post(ep, decision, format="json")
    assert result.status_code == 200, result.data
    env = Environment.objects.get(pk=result.data["environment_id"])
    assert env.runner_id is None and env.pool_id is None and env.configuration["project_runners"]
    assert env.template.configuration["allowed_cidrs"] == ["10.42.2.0/24"]
    assert env.target.openapi["x-asoc-workflow"] == spec["x-asoc-workflow"]
    assert EnvironmentRequest.objects.get(id=created.data["id"]).configuration["openapi"] == spec
    callback, operation, lease = queue_and_lease({**s, "id": str(env.pk)})
    assert lease["target_id"] == str(env.pk)
