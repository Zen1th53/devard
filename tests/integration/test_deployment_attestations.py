import copy
import time
from datetime import timedelta

import pytest
from core import ci_environment, dast
from core.environment_models import (
    Environment,
    EnvironmentDeploymentAttestation,
    EnvironmentOperation,
)
from core.models import RepositoryConnection
from django.db import transaction
from django.utils import timezone
from rest_framework.test import APIClient

from tests.integration.test_dast import client
from tests.integration.test_dast import target as target
from tests.integration.test_environments import check_body
from tests.integration.test_environments import setup as setup
from tests.integration.test_execution import job as job

pytestmark = pytest.mark.django_db(transaction=True)
CAPS = ["env_onboarding_v1", "environment_gateway_v1", "external_deployment_attestation_v1"]


@pytest.fixture
def external(setup):
    s = setup
    repo = RepositoryConnection.objects.create(
        project=s["run"].project,
        secret_ref="test",
        instance_id="test",
        remote_project_id=17,
        repository_path="org/app",
        web_url="https://git.example.test/org/app",
        default_branch="main",
        allowed_refs=["main"],
        verified_at=timezone.now(),
    )
    sha = "d" * 40
    s["run"].snapshot.origin = {
        "kind": "gitlab",
        "remote_project_id": 17,
        "web_url": repo.web_url,
        "commit_sha": sha,
        "ref": "main",
    }
    s["run"].snapshot.save(update_fields=["origin"])
    template = copy.deepcopy(s["template"])
    template["mode"] = "existing"
    template["configuration"].update(
        allowed_images=[],
        allowed_cidrs=["10.42.0.0/16"],
        deployment_probe={
            "path": "/.well-known/deployment",
            "repository": repo.web_url,
            "expected_deployment_id": "cluster/ns/service",
            "max_age_seconds": 900,
        },
    )
    created = s["owner"].post(s["ep"] + "/templates", template, format="json")
    assert created.status_code == 201, created.data
    payload = {
        **s["payload"],
        "origin": "https://staging.example.test",
        "template_id": created.data["id"],
        "application": {},
        "ci_enabled": True,
    }
    response = s["owner"].post(s["ep"], payload, format="json")
    assert response.status_code == 201, response.data
    s = {**s, "id": response.data["id"], "payload": payload, "sha": sha, "repo": repo}
    result = client(s["approver"]).post(
        s["ep"] + "/" + s["id"] + "/approve",
        {"revision": 1, "reason": "Independent external probe approval"},
        format="json",
    )
    assert result.status_code == 200, result.data
    result = s["owner"].post(
        s["ep"] + "/" + s["id"] + "/operations", {"kind": "provision"}, format="json"
    )
    assert result.status_code == 201
    worker, url, _ = lease(s, CAPS)
    result = worker.post(url + "/complete", check_report(s), format="json")
    assert result.status_code == 200, result.data
    return s


def check_report(s):
    body = check_body(s)
    body["binding"]["connection"] = {
        "mode": "existing",
        "gateway_host": "appsec-target",
        "gateway_port": 8080,
        "allowed_cidrs": ["10.42.0.0/16"],
    }
    body["binding"]["gateway_egress_network"] = "appsec-env-egress-" + s["id"].replace("-", "")
    for check in body["checks"]:
        if check["kind"] == "tls":
            check.update(status="passed", code="tls_verified")
    return body


def lease(s, caps):
    result = s["worker"].post(
        "/api/v1/internal/environments/lease", {"capabilities": caps}, format="json"
    )
    assert result.status_code == 200, result.data
    worker = APIClient()
    worker.credentials(HTTP_AUTHORIZATION="Bearer " + result.data["capability"])
    return (
        worker,
        "/api/v1/internal/environments/operations/" + result.data["operation_id"],
        result.data,
    )


def attest_report(s, leased):
    return {
        **check_report(s),
        "deployment": {
            "repository": s["repo"].web_url,
            "commit_sha": s["sha"],
            "image_id": "sha256:" + "f" * 64,
            "deployment_id": "cluster/ns/service",
            "observed_at": time.time(),
            "challenge": leased["attestation_challenge"],
        },
    }


def attest(s):
    result = s["owner"].post(
        s["ep"] + "/" + s["id"] + "/deployment-attestations", {"revision": 1}, format="json"
    )
    assert result.status_code == 201, result.data
    worker, url, leased = lease(s, CAPS)
    result = worker.post(url + "/complete", attest_report(s, leased), format="json")
    assert result.status_code == 200, result.data
    return EnvironmentDeploymentAttestation.objects.get(operation_id=leased["operation_id"])


def test_attestation_is_observed_by_selected_worker_and_requires_exact_challenge(external):
    s = external
    endpoint = s["ep"] + "/" + s["id"] + "/deployment-attestations"
    assert client(s["approver"]).post(endpoint, {"revision": 1}, format="json").status_code == 403
    assert (
        s["owner"]
        .post(endpoint, {"revision": 1, "commit_sha": s["sha"]}, format="json")
        .status_code
        == 400
    )
    assert s["owner"].post(endpoint, {"revision": 1}, format="json").status_code == 201
    assert s["owner"].get(s["ep"] + "/" + s["id"]).data["state"] == "ready"
    assert (
        s["worker"]
        .post(
            "/api/v1/internal/environments/lease",
            {"capabilities": ["env_onboarding_v1", "environment_gateway_v1"]},
            format="json",
        )
        .status_code
        == 204
    )
    worker, url, leased = lease(s, CAPS)
    body = attest_report(s, leased)
    forged = copy.deepcopy(body)
    forged["deployment"]["challenge"] = "wrong"
    assert worker.post(url + "/complete", forged, format="json").status_code == 400
    forged = copy.deepcopy(body)
    forged["deployment"]["commit_sha"] = "a" * 40
    assert worker.post(url + "/complete", forged, format="json").status_code == 400
    forged = copy.deepcopy(body)
    forged["deployment"]["observed_at"] = time.time() - 1800
    assert worker.post(url + "/complete", forged, format="json").status_code == 400
    result = worker.post(url + "/complete", body, format="json")
    assert result.status_code == 200, result.data
    assert worker.post(url + "/complete", body, format="json").status_code == 200
    assert EnvironmentDeploymentAttestation.objects.count() == 1
    current = s["owner"].get(endpoint).data["current"]
    assert (
        current["commit_sha"] == s["sha"]
        and current["valid"]
        and isinstance(current["expires_at"], str)
    )
    env = Environment.objects.get(target_id=s["id"])
    assert dast.ready(env.target)
    assert dast.binding(env.target)["deployment_attestation"]["id"] == current["id"]
    assert "deployment" not in dast.binding(env.target)


@pytest.mark.parametrize("change", ["expiry", "runner_rotation", "revision", "revoke"])
def test_proof_invalidated_by_expiry_revision_or_authority(external, change):
    s = external
    proof = attest(s)
    if change == "expiry":
        proof.expires_at = timezone.now() - timedelta(seconds=1)
        proof.save()
    if change == "runner_rotation":
        s["runner"].revision += 1
        s["runner"].save()
    if change == "revision":
        result = s["owner"].put(
            s["ep"] + "/" + s["id"],
            {"revision": 1, "reason": "Change deployment scope", "max_rps": 3},
            format="json",
        )
        assert result.status_code == 200
    if change == "revoke":
        proof.revoked_at = timezone.now()
        proof.save()
    assert (
        s["owner"].get(s["ep"] + "/" + s["id"] + "/deployment-attestations").data["current"] is None
    )
    result = s["owner"].post(
        f"/api/v1/projects/{s['run'].project_id}/dast/runs",
        {"target_id": s["id"], "scanner": "zap", "mode": "baseline"},
        format="json",
        HTTP_IDEMPOTENCY_KEY="stale-proof",
    )
    assert result.status_code == 400, result.data


def test_scan_requires_before_and_after_proof_and_gate_expires_with_it(external):
    s = external
    proof = attest(s)
    run = s["run"]
    spec = {
        "target": s["id"],
        "revision": 1,
        "scanners": ["zap"],
        "mode": "baseline",
        "network_ref": "environment-" + s["id"].replace("-", ""),
    }
    run.profile = {**run.profile, "ci_environments": [spec]}
    run.save()
    target = ci_environment.target_for(run, spec)
    queued, _ = dast.queue_run(
        s["user"],
        run.project_id,
        {"target_id": target.id, "scanner": "zap", "mode": "baseline"},
        ci_environment.job_key(run, "zap"),
    )
    assert (
        s["worker"]
        .post(
            "/api/v1/internal/dast/lease",
            {"scanners": ["zap"], "capabilities": ["environment_gateway_v1"]},
            format="json",
        )
        .status_code
        == 204
    )
    leased = s["worker"].post(
        "/api/v1/internal/dast/lease",
        {
            "scanners": ["zap"],
            "capabilities": ["environment_gateway_v1", "external_deployment_attestation_v1"],
        },
        format="json",
    )
    assert leased.status_code == 200, leased.data
    assert leased.data["deployment_attestation"]["id"] == str(proof.id)
    receipt = {
        key: leased.data["deployment_attestation"][key]
        for key in ["id", "repository", "commit_sha", "image_id", "deployment_id"]
    }
    receipt.update(before_verified=True, after_verified=True)
    worker = APIClient()
    worker.credentials(HTTP_AUTHORIZATION="Bearer " + leased.data["capability"])
    endpoint = "/api/v1/internal/dast/runs/" + str(queued.id) + "/complete"
    body = {
        "status": "completed",
        "results": [],
        "health": {"status_code": 200, "auth_verified": False},
    }
    assert worker.post(endpoint, body, format="json").status_code == 400
    body["health"]["deployment_attestation"] = {**receipt, "after_verified": False}
    assert worker.post(endpoint, body, format="json").status_code == 400
    body["health"]["deployment_attestation"] = receipt
    result = worker.post(endpoint, body, format="json")
    assert result.status_code == 200, result.data
    captured = ci_environment.capture(run, timezone.now())
    status, _, expiry = ci_environment.decision(captured[0])
    assert status == "pass", captured
    assert expiry == proof.expires_at
    assert ci_environment.live_validity(run, captured)
    proof.expires_at = timezone.now() - timedelta(seconds=1)
    proof.save()
    assert not ci_environment.live_validity(run, captured)


def test_ci_automatically_queues_and_waits_for_deployment_observation(external):
    s = external
    run = s["run"]
    ci_environment.schedule(run)
    with transaction.atomic():
        assert not ci_environment.poll(run)
    run.refresh_from_db()
    spec = run.profile["ci_environments"][0]
    assert spec["attestation_operation_id"]
    assert (
        EnvironmentOperation.objects.get(pk=spec["attestation_operation_id"]).kind
        == "attest_deployment"
    )
    with transaction.atomic():
        assert not ci_environment.poll(run)
    assert EnvironmentOperation.objects.filter(kind="attest_deployment").count() == 1
    worker, url, leased = lease(s, CAPS)
    response = worker.post(url + "/complete", attest_report(s, leased), format="json")
    assert response.status_code == 200, response.data
    with transaction.atomic():
        assert not ci_environment.poll(run)
    assert dast.DastRun.objects.filter(
        target_id=s["id"], idempotency_key=ci_environment.job_key(run, "zap"), status="queued"
    ).exists()
