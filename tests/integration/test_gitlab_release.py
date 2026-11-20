"""Protected tag identity and release-evidence decisions; no fake publication control."""

import json
from datetime import timedelta

import pytest
from core import gates, profile
from core.gitlab_release import Decision
from core.models import CICheck, GateEvaluation, SecurityHold
from django.utils import timezone
from rest_framework.test import APIRequestFactory, force_authenticate

from tests.gitlab_fixture import gitlab_server as gitlab_server
from tests.integration.test_ci_oidc import identity as identity
from tests.integration.test_ci_oidc import post
from tests.integration.test_execution import job as job
from tests.integration.test_repositories import source as source

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture
def tag_identity(identity, admission_scanner_profiles):
    source, trust, key, claims, context, data = identity
    config = json.loads(source[5].read_text())
    config["credentials"]["scoped"]["allowed_refs"].append("v*")
    source[5].write_text(json.dumps(config))
    claims.update(ref="v1.0.0", ref_type="tag", ref_path="refs/tags/v1.0.0")
    context.update(ref="v1.0.0", ref_type="tag")
    data["/pipelines/101"].update(ref="v1.0.0", tag=True)
    data["/repository/tags/v1.0.0"] = {
        "name": "v1.0.0",
        "protected": True,
        "commit": {"id": context["commit_sha"]},
    }
    data["/pipelines?ref=v1.0.0&per_page=20&order_by=id&sort=desc"] = [{"id": 101}]
    return identity


def test_protected_tag_signed_job_creates_separate_ci_check(tag_identity):
    response = post(tag_identity)
    assert response.status_code == 202, response.data
    row = CICheck.objects.get()
    assert row.context["ref_type"] == "tag" and row.context["ref"] == "v1.0.0"
    assert row.source_import.expected_sha == tag_identity[4]["commit_sha"]
    assert "token" not in row.identity


@pytest.mark.parametrize(
    "case",
    ["unprotected_claim", "unprotected_tag", "moved_tag", "branch_pipeline", "wrong_signed_kind"],
)
def test_tag_confusion_or_unprotected_context_fails_closed(tag_identity, case):
    changes = {}
    if case == "unprotected_claim":
        changes = {"ref_protected": "false"}
    elif case == "unprotected_tag":
        tag_identity[5]["/repository/tags/v1.0.0"]["protected"] = False
    elif case == "moved_tag":
        tag_identity[5]["/repository/tags/v1.0.0"]["commit"]["id"] = "d" * 40
    elif case == "branch_pipeline":
        tag_identity[5]["/pipelines/101"]["tag"] = False
    elif case == "wrong_signed_kind":
        changes = {"ref_type": "branch", "ref_path": "refs/heads/v1.0.0"}
    assert post(tag_identity, changes).status_code in {400, 401, 503}
    assert not CICheck.objects.exists()


def decision(identity, query="tag=v1.0.0"):
    source = identity[0]
    req = APIRequestFactory().get("/?" + query)
    force_authenticate(req, user=source[1])
    return Decision.as_view()(req, id=source[0].project_id)


def seed_gate(identity):
    assert post(identity).status_code == 202
    check = CICheck.objects.get()
    run, user = identity[0][:2]
    check.source_import.run = run
    check.source_import.save(update_fields=["run"])
    inputs = gates.capture(run, timezone.now())
    inputs.update(
        run_status="completed",
        coverage="complete",
        finished_at=(timezone.now() - timedelta(seconds=1)).isoformat(),
        observations=[],
        ci_context=check.context,
        ci_identity=check.identity,
        source={
            "kind": "gitlab",
            "commit_sha": check.context["commit_sha"],
            "tree_sha": "b" * 40,
            "instance_url": check.context["instance_url"],
            "remote_project_id": 7,
            "ref": "v1.0.0",
            "repository_path": "org/repo",
            "web_url": check.context["instance_url"] + "/org/repo",
        },
        jobs=[
            {
                "scanner": name,
                "required": True,
                "profile_sha256": gates.digest(profile.static_job_profile(name)),
                "status": "succeeded",
                "coverage": "complete",
                "database_built_at": (timezone.now() - timedelta(minutes=1)).isoformat(),
            }
            for name in ["semgrep", "gitleaks", "syft", "grype"]
        ],
    )
    status, reasons, expires = gates.verdict(inputs, check.policy.document)
    assert status == "pass"
    check.gate = GateEvaluation.objects.create(
        run=run,
        policy=check.policy,
        actor=user,
        evaluated_at=timezone.now(),
        expires_at=expires,
        status=status,
        reasons=reasons,
        inputs=inputs,
        input_sha256=gates.digest(inputs),
    )
    check.save(update_fields=["gate"])
    identity[5]["/jobs/12"]["status"] = "success"
    identity[5]["/pipelines/101"]["status"] = "success"
    return check


def test_release_decision_requires_tag_gate_and_never_claims_publication_enforcement(tag_identity):
    check = seed_gate(tag_identity)
    result = decision(tag_identity)
    assert result.status_code == 200 and result.data["allowed"]
    assert result.data["publication_enforced"] is False and result.data["gate_id"] == check.gate_id
    # Same-name/same-SHA branch gate is not tag evidence.
    check.context = {k: v for k, v in check.context.items() if k != "ref_type"}
    check.save(update_fields=["context"])
    assert decision(tag_identity).data["code"] == "gate_missing"


def test_release_decision_rechecks_expiry_hold_and_current_tag(tag_identity):
    check = seed_gate(tag_identity)
    gate = check.gate
    original = gate.expires_at
    GateEvaluation.objects.filter(id=gate.id).update(
        expires_at=timezone.now() - timedelta(seconds=1)
    )
    assert decision(tag_identity).data["code"] == "gate_expired"
    GateEvaluation.objects.filter(id=gate.id).update(expires_at=original)
    source = tag_identity[0]
    hold = SecurityHold.objects.create(
        project=source[0].project,
        created_by=source[1],
        reason="Investigation",
        expires_at=timezone.now() + timedelta(hours=1),
    )
    assert decision(tag_identity).data["code"] == "security_hold"
    hold.released_at = timezone.now()
    hold.save(update_fields=["released_at"])
    tag_identity[5]["/repository/tags/v1.0.0"]["commit"]["id"] = "e" * 40
    assert decision(tag_identity).data["code"] == "ci_tag_context_mismatch"


def test_release_can_be_checked_against_an_exact_release_candidate(tag_identity):
    check = seed_gate(tag_identity)
    sha = check.context["commit_sha"]
    response = decision(tag_identity, f"tag=v1.0.0&expected_sha={sha}&expected_pipeline_id=101")
    assert response.data["allowed"] and response["Cache-Control"] == "no-store"
    for params, code in [
        (f"expected_sha={'a' * 40}", "expected_sha_changed"),
        ("expected_pipeline_id=99", "expected_pipeline_changed"),
    ]:
        response = decision(tag_identity, "tag=v1.0.0&" + params)
        assert not response.data["allowed"] and response.data["code"] == code
    for invalid in ["expected_sha=", "expected_pipeline_id=01", "tag=v1.0.0", "other=1"]:
        assert decision(tag_identity, "tag=v1.0.0&" + invalid).status_code == 400


def test_release_requires_gate_from_current_non_retried_job(tag_identity):
    check = seed_gate(tag_identity)
    data = tag_identity[5]
    key = "/pipelines/101/jobs?include_retried=false&per_page=100&page=1"
    current = dict(data["/jobs/12"], id=15)
    data[key] = [current]
    assert decision(tag_identity).data["code"] == "gate_missing"
    data[key] = [current, data["/jobs/12"]]
    assert decision(tag_identity).data["code"] == "job_ambiguous"
    data[key] = [dict(name="other") for _ in range(100)]
    data[key.removesuffix("page=1") + "page=2"] = [data["/jobs/12"]]
    assert decision(tag_identity).data["gate_id"] == check.gate_id
