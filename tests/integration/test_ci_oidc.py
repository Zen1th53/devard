import copy
import time
from datetime import timedelta

import pytest
from core import ci_oidc, gitlab
from core.models import CICheck, CITrust, RepositoryConnection
from django.utils import timezone
from joserfc import jwt
from joserfc.jwk import KeySet, RSAKey
from rest_framework.test import APIClient

from tests.gitlab_fixture import gitlab_server as gitlab_server
from tests.integration.test_execution import job as job
from tests.integration.test_repositories import source as source

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture
def identity(source, monkeypatch):
    run, user, viewer, human, server, path = source
    connection = RepositoryConnection.objects.get()
    trust = CITrust.objects.create(
        connection=connection,
        connection_revision=connection.revision,
        issued_by=user,
        config_path="appsec.yml@security/policy:" + "b" * 40,
        runner_ids=[9],
        activated_at=timezone.now() - timedelta(minutes=1),
    )
    key = RSAKey.generate_key(2048, parameters={"kid": "fixture-signing-key"})
    public = key.as_dict(private=False)
    monkeypatch.setattr(
        ci_oidc, "keys", lambda issuer, refresh=False: KeySet.import_key_set({"keys": [public]})
    )
    context = {
        "instance_url": server.url,
        "remote_project_id": 7,
        "pipeline_id": 101,
        "ref": "main",
        "commit_sha": server.first,
        "source": "push",
    }
    now = int(time.time())
    claims = {
        "iss": server.url,
        "aud": ci_oidc.audience(trust),
        "exp": now + 900,
        "iat": now,
        "nbf": now - 1,
        "sub": "project_id:7:ref_type:branch:ref:main",
        "jti": "unique-job-proof",
        "project_id": "7",
        "job_project_id": "7",
        "pipeline_id": "101",
        "job_id": "12",
        "runner_id": 9,
        "sha": server.first,
        "pipeline_source": "push",
        "ref": "main",
        "ref_path": "refs/heads/main",
        "ref_type": "branch",
        "ref_protected": "true",
    }
    settings = {
        "id": 7,
        "ci_config_path": trust.config_path,
        "only_allow_merge_if_pipeline_succeeds": True,
        "allow_merge_on_skipped_pipeline": False,
        "ci_pipeline_variables_minimum_override_role": "no_one_allowed",
    }
    pipeline = {
        "id": 101,
        "project_id": 7,
        "sha": server.first,
        "source": "push",
        "tag": False,
        "ref": "main",
        "created_at": timezone.now().isoformat(),
    }
    job_ = {
        "id": 12,
        "name": "appsec_gate",
        "status": "running",
        "allow_failure": False,
        "pipeline": {"id": 101},
        "commit": {"id": server.first},
        "runner": {"id": 9},
    }
    mr = {
        "state": "opened",
        "source_project_id": 7,
        "target_project_id": 7,
        "sha": server.first,
        "source_branch": "feature/test",
        "target_branch": "main",
    }
    data = {
        "": settings,
        "/pipelines/101": pipeline,
        "/repository/branches/main": {
            "name": "main",
            "protected": True,
            "commit": {"id": "c" * 40},
        },
        "/jobs/12": job_,
        "/pipelines/101/jobs?include_retried=false&per_page=100&page=1": [job_],
        "/merge_requests/1": mr,
        "/merge_requests/1/pipelines?per_page=100": [{"id": 101, "sha": server.first}],
    }

    def get(b, path):
        return copy.deepcopy(data[path])

    monkeypatch.setattr(ci_oidc, "get", get)
    monkeypatch.setattr(gitlab, "get", get)
    return source, trust, key, claims, context, data


def client(identity, changes=None, key=None):
    _, _, private, claims, _, _ = identity
    raw = jwt.encode(
        {"alg": "RS256", "kid": "fixture-signing-key"},
        {**claims, **(changes or {})},
        key or private,
    )
    c = APIClient()
    c.credentials(HTTP_AUTHORIZATION="Bearer " + raw)
    return c


def post(identity, changes=None, payload=None, key=None):
    source, _, _, _, context, _ = identity
    return client(identity, changes, key).post(
        "/api/v1/ci/projects/" + str(source[0].project_id) + "/checks",
        payload or context,
        format="json",
    )


def test_signed_job_creates_exact_check_and_cannot_authenticate_human_api(identity):
    response = post(identity)
    assert response.status_code == 202, response.data
    row = CICheck.objects.get()
    assert row.token_id is None and row.trust_id == identity[1].id and row.job_id == 12
    assert row.identity["jti_sha256"] and "unique-job-proof" not in str(row.identity)
    assert post(identity).data["id"] == row.id
    assert (
        client(identity).get("/api/v1/projects/" + str(identity[0][0].project_id)).status_code
        == 403
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"iss": "https://foreign.invalid"},
        {"aud": "other-service"},
        {"exp": 1},
        {"nbf": 9999999999},
        {"project_id": "8"},
        {"job_project_id": "8"},
        {"sha": "a" * 40},
        {"pipeline_source": "web"},
        {"ref_type": "tag"},
        {"ref_protected": "false"},
    ],
)
def test_bad_signed_claims_or_payload_cannot_create_gate(identity, changes):
    response = post(identity, changes)
    assert response.status_code in {400, 401}, response.data
    assert not CICheck.objects.exists()


def test_forged_signature_wrong_job_runner_and_downgrade_rejected(identity):
    assert post(identity, key=RSAKey.generate_key(2048)).status_code == 401
    identity[5]["/jobs/12"]["runner"]["id"] = 10
    assert post(identity).status_code == 503
    assert not CICheck.objects.exists()
    from core.models import CIToken

    from tests.integration.test_ci import digest_string

    raw = "asoc_ci_" + "a" * 43
    source, trust, _, _, _, _ = identity
    CIToken.objects.create(
        project=source[0].project,
        connection=trust.connection,
        connection_revision=trust.connection_revision,
        issued_by=trust.issued_by,
        name="legacy token before trust",
        token_sha256=digest_string(raw),
        expires_at=timezone.now() + timedelta(hours=1),
    )
    c = APIClient()
    c.credentials(HTTP_AUTHORIZATION="Bearer " + raw)
    assert c.post("/api/v1/ci/checks", identity[4], format="json").status_code == 401
    CITrust.objects.update(enabled=False)
    assert post(identity).status_code == 401


@pytest.mark.parametrize(
    "change",
    [
        {"ci_config_path": "attacker.yml"},
        {"only_allow_merge_if_pipeline_succeeds": False},
        {"allow_merge_on_skipped_pipeline": True},
        {"ci_pipeline_variables_minimum_override_role": "developer"},
    ],
)
def test_untrusted_ci_configuration_fails_closed(identity, change):
    identity[5][""].update(change)
    assert post(identity).status_code == 503 and not CICheck.objects.exists()


def test_same_project_mr_matches_current_source_sha_and_protected_target(identity):
    source, trust, key, claims, context, data = identity
    # Extend the approved scope in private backing, as a project owner would do.
    import json

    p = source[5]
    config = json.loads(p.read_text())
    config["credentials"]["scoped"]["allowed_refs"] = ["main", "feature/*"]
    p.write_text(json.dumps(config))
    mr_claims = {
        "pipeline_source": "merge_request_event",
        "ref": "feature/test",
        "ref_path": "refs/heads/feature/test",
        "ref_protected": "false",
    }
    payload = {
        **context,
        "source": "merge_request_event",
        "ref": "feature/test",
        "mr_iid": 1,
        "target_ref": "main",
    }
    data["/pipelines/101"].update(source="merge_request_event", ref="refs/merge-requests/1/head")
    assert post(identity, mr_claims, payload).status_code == 202
    data["/merge_requests/1"]["sha"] = "c" * 40
    assert post(identity, mr_claims, payload).status_code == 503
    data["/merge_requests/1"]["sha"] = context["commit_sha"]
    data["/merge_requests/1"]["source_project_id"] = 8
    assert post(identity, mr_claims, payload).status_code == 503


def test_trust_revision_and_connection_rotation_invalidate_oidc(identity):
    CITrust.objects.update(revision=2, enabled=False)
    assert post(identity).status_code == 401
    CITrust.objects.update(enabled=True)
    RepositoryConnection.objects.update(revision=2)
    assert post(identity).status_code == 401


def test_trust_admin_requires_role_csrf_and_can_pause_during_gitlab_outage(identity, monkeypatch):
    source, trust, _, _, _, _ = identity
    run, user, viewer, human, _, _ = source
    endpoint = f"/api/v1/projects/{run.project_id}/ci-trust"
    payload = {"config_path": trust.config_path, "runner_ids": [9], "enabled": False}
    read = APIClient()
    read.force_authenticate(viewer)
    assert read.get(endpoint).data["can_manage"] is False
    assert read.post(endpoint, payload, format="json").status_code == 403
    session = APIClient(enforce_csrf_checks=True)
    session.force_login(user)
    assert session.post(endpoint, payload, format="json").status_code == 403

    def unavailable(*args):
        raise gitlab.FetchError("remote_unavailable")

    monkeypatch.setattr(ci_oidc, "get", unavailable)
    paused = human.post(endpoint, payload, format="json")
    assert paused.status_code == 200 and paused.data["enabled"] is False
    assert human.get(f"/api/v1/projects/{run.project_id}/ci-tokens").data["oidc_required"] is True
    assert (
        human.post(
            f"/api/v1/projects/{run.project_id}/ci-tokens", {"name": "downgrade"}, format="json"
        ).status_code
        == 400
    )
    assert post(identity).status_code == 401


def test_finished_job_cannot_reuse_saved_pass_and_new_job_cannot_read_previous_check(identity):
    created = post(identity)
    assert created.status_code == 202
    source, _, _, _, _, data = identity
    endpoint = f"/api/v1/ci/projects/{source[0].project_id}/checks/{created.data['id']}"
    assert client(identity, {"job_id": "13", "jti": "another-job"}).get(endpoint).status_code == 404
    data["/jobs/12"]["status"] = "success"
    assert client(identity).get(endpoint).status_code == 503


def test_jwt_header_cannot_select_network_key_source(identity, monkeypatch):
    source, _, key, claims, _, _ = identity

    def never(*a, **kw):
        pytest.fail("Untrusted header must be rejected before key fetch")

    monkeypatch.setattr(ci_oidc, "keys", never)
    raw = jwt.encode(
        {"alg": "RS256", "kid": "fixture-signing-key", "jku": "https://foreign.invalid/keys"},
        claims,
        key,
    )
    c = APIClient()
    c.credentials(HTTP_AUTHORIZATION="Bearer " + raw)
    assert (
        c.post(
            f"/api/v1/ci/projects/{source[0].project_id}/checks", identity[4], format="json"
        ).status_code
        == 401
    )


def test_oidc_gate_captures_and_replays_signed_job_identity(identity):
    from core.gates import GITLAB_OIDC_POLICY, capture, verdict

    source, trust, _, _, context, _ = identity
    assert post(identity).status_code == 202
    check = CICheck.objects.get()
    inputs = capture(source[0], timezone.now())
    inputs.update(
        run_status="completed",
        coverage="complete",
        finished_at=(timezone.now() - timedelta(seconds=1)).isoformat(),
        observations=[],
        ci_context=context,
        ci_identity=check.identity,
        source={
            "kind": "gitlab",
            "commit_sha": context["commit_sha"],
            "tree_sha": "b" * 40,
            "instance_url": context["instance_url"],
            "remote_project_id": 7,
            "ref": "main",
            "repository_path": "org/repo",
            "web_url": context["instance_url"] + "/org/repo",
        },
        jobs=[
            {
                "scanner": name,
                "status": "succeeded",
                "coverage": "complete",
                "database_built_at": (timezone.now() - timedelta(minutes=1)).isoformat(),
            }
            for name in ["semgrep", "gitleaks", "syft", "grype"]
        ],
    )
    assert verdict(inputs, GITLAB_OIDC_POLICY)[0] == "pass"
    missing = copy.deepcopy(inputs)
    missing["ci_identity"] = {}
    assert verdict(missing, GITLAB_OIDC_POLICY)[0] == "error"
    expired = copy.deepcopy(inputs)
    expired["ci_identity"]["expires_at"] = 1
    assert verdict(expired, GITLAB_OIDC_POLICY)[0] == "error"
    wrong = copy.deepcopy(inputs)
    wrong["ci_context"]["commit_sha"] = "a" * 40
    assert verdict(wrong, GITLAB_OIDC_POLICY)[0] == "error"


@pytest.mark.parametrize(
    "mode,ref",
    [
        ("merged_result", "refs/merge-requests/1/merge"),
        ("merge_train", "refs/merge-requests/1/merge"),
        ("detached", "refs/merge-requests/1/merge"),
    ],
)
def test_synthetic_merge_or_train_never_reuses_source_sha_gate(identity, mode, ref):
    source, _, _, _, context, data = identity
    import json

    config = json.loads(source[5].read_text())
    config["credentials"]["scoped"]["allowed_refs"] = ["main", "feature/*"]
    source[5].write_text(json.dumps(config))
    data["/pipelines/101"].update(source="merge_request_event", ref=ref)
    payload = {
        **context,
        "source": "merge_request_event",
        "ref": "feature/test",
        "mr_iid": 1,
        "target_ref": "main",
        "mr_mode": mode,
    }
    claims = {
        "pipeline_source": "merge_request_event",
        "ref": "feature/test",
        "ref_path": "refs/heads/feature/test",
        "ref_protected": "false",
    }
    response = post(identity, claims, payload)
    assert response.status_code in {400, 503}
    assert not CICheck.objects.exists()


def test_detached_mr_context_pins_target_sha_and_target_movement_invalidates_job(identity):
    source, trust, _, _, context, data = identity
    import json

    config = json.loads(source[5].read_text())
    config["credentials"]["scoped"]["allowed_refs"] = ["main", "feature/*"]
    source[5].write_text(json.dumps(config))
    data["/pipelines/101"].update(source="merge_request_event", ref="refs/merge-requests/1/head")
    payload = {
        **context,
        "source": "merge_request_event",
        "ref": "feature/test",
        "mr_iid": 1,
        "target_ref": "main",
    }
    claims = {
        "pipeline_source": "merge_request_event",
        "ref": "feature/test",
        "ref_path": "refs/heads/feature/test",
        "ref_protected": "false",
    }
    created = post(identity, claims, payload)
    assert created.status_code == 202
    assert created.data["context"]["target_sha"] == "c" * 40
    data["/repository/branches/main"]["commit"]["id"] = "d" * 40
    from core.ci_oidc import validate_saved
    from core.gitlab import FetchError

    with pytest.raises(FetchError, match="ci_mr_context_mismatch"):
        validate_saved(CICheck.objects.get())
