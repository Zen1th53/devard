"""Admission state machine with signed hook requests. GitLab remote is a fixture here."""

import hashlib
import hmac
import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
import requests
from core import gates, profile
from core import merge_broker as mb
from core.models import (
    AuditEvent,
    CICheck,
    GateEvaluation,
    Membership,
    MergeAttempt,
    MergeBroker,
    SecurityHold,
)
from django.db import close_old_connections
from django.utils import timezone
from rest_framework.test import APIClient

from tests.gitlab_fixture import gitlab_server as gitlab_server
from tests.integration.test_ci_oidc import identity as identity
from tests.integration.test_ci_oidc import post
from tests.integration.test_execution import job as job
from tests.integration.test_repositories import source as source

pytestmark = pytest.mark.django_db(transaction=True)


def human(user):
    c = APIClient()
    c.force_authenticate(user)
    return c


@pytest.fixture
def broker(identity, monkeypatch, settings, admission_scanner_profiles):
    source, trust, _, _, context, data = identity
    run, user, viewer, _, server, path = source
    config = json.loads(path.read_text())
    config["credentials"]["scoped"]["allowed_refs"] = ["main", "feature/*"]
    config["merge_credentials"] = {
        "merge-only": {
            "platform_project_id": str(run.project_id),
            "project_id": 7,
            "instance_id": "fixture",
            "target_refs": ["main"],
            "hook_key": "k" * 43,
            "token": "merge-bot-api-token",
            "bot_user_id": 21,
            "hook_sha256": hashlib.sha256(mb.HOOK_PATH.read_bytes()).hexdigest(),
        }
    }
    settings.GITLAB_MERGE_CONFIG_PATH = path.with_name("merge.json")
    settings.GITLAB_MERGE_CONFIG_PATH.write_text(
        json.dumps({"merge_credentials": config["merge_credentials"]})
    )
    settings.GITLAB_MERGE_CONFIG_PATH.chmod(0o600)
    path.write_text(json.dumps({k: v for k, v in config.items() if k != "merge_credentials"}))
    context.update(source="merge_request_event", ref="feature/test", mr_iid=1, target_ref="main")
    data["/pipelines/101"].update(source="merge_request_event", ref="refs/merge-requests/1/head")
    response = post(
        identity,
        {
            "pipeline_source": "merge_request_event",
            "ref": "feature/test",
            "ref_path": "refs/heads/feature/test",
            "ref_protected": "false",
        },
        context,
    )
    assert response.status_code == 202, response.data
    context.update(response.data["context"])
    check = CICheck.objects.get()
    check.source_import.run = run
    check.source_import.save(update_fields=["run"])
    inputs = gates.capture(run, timezone.now())
    inputs.update(
        run_status="completed",
        coverage="complete",
        finished_at=(timezone.now() - timedelta(seconds=1)).isoformat(),
        observations=[],
        ci_context=context,
        ci_identity=check.identity,
        source={
            "kind": "gitlab",
            "commit_sha": server.first,
            "tree_sha": "b" * 40,
            "instance_url": server.url,
            "remote_project_id": 7,
            "ref": "feature/test",
            "repository_path": "org/repo",
            "web_url": server.url + "/org/repo",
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
    status, reasons, expires = gates.verdict(inputs, gates.GITLAB_OIDC_POLICY)
    assert status == "pass"
    gate = GateEvaluation.objects.create(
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
    check.gate = gate
    check.save(update_fields=["gate"])
    row = MergeBroker.objects.create(
        connection=trust.connection,
        connection_revision=trust.connection_revision,
        issued_by=user,
        secret_ref="merge-only",
        target_ref="main",
    )
    data[""].update(merge_method="merge", squash_option="never")
    data["/protected_branches/main"] = {
        "name": "main",
        "allow_force_push": False,
        "push_access_levels": [{"access_level": 0}],
        "merge_access_levels": [{"access_level": 40}],
    }
    data["/jobs/12"]["status"] = "success"
    data["/pipelines/101"]["status"] = "success"
    data["/merge_requests/1"]["head_pipeline"] = {
        "id": 101,
        "sha": server.first,
        "status": "success",
    }
    data["/repository/branches/main"]["commit"] = {"id": "c" * 40}
    monkeypatch.setattr(mb, "remote", lambda b, path, **kw: (200, {"id": 21, "state": "active"}))
    return row, run, user, viewer, check, data, config


def hook_payload(row, config, nonce, new="d" * 40):
    return {
        "attempt_id": str(row.id),
        "nonce": nonce,
        "project_id": str(row.project_id),
        "gl_repository": "project-7",
        "gl_id": "user-21",
        "protocol": "web",
        "ref": "refs/heads/main",
        "old_sha": row.authorization["target_sha"],
        "new_sha": new,
        "parents": [row.authorization["target_sha"], row.expected_sha],
    }


def permit(payload, config, sign=True):
    raw = json.dumps(payload).encode()
    key = config["merge_credentials"]["merge-only"]["hook_key"]
    signature = hmac.new(key.encode(), raw, hashlib.sha256).hexdigest() if sign else "invalid"
    return APIClient().post(
        "/api/v1/internal/gitlab/merge-permit",
        raw,
        content_type="application/json",
        HTTP_X_APPSEC_HOOK_SIGNATURE=signature,
    )


@pytest.mark.parametrize(
    "mode, expected",
    [
        ("fork", "mr_fork_unsupported"),
        ("merge", "mr_synthetic_unsupported"),
        ("train", "mr_synthetic_unsupported"),
        ("unknown-ref", "mr_pipeline_unverified"),
    ],
)
def test_read_only_diagnostics_for_unsupported_merge_contexts(broker, monkeypatch, mode, expected):
    row, run, _, viewer, _, data, _ = broker
    if mode == "fork":
        data["/merge_requests/1"]["source_project_id"] = row.connection.remote_project_id + 1
    else:
        data["/pipelines/101"]["ref"] = "refs/merge-requests/1/" + mode
    reads = []
    get = mb.gitlab.get

    def read_metadata(binding, path):
        assert binding["project_id"] == row.connection.remote_project_id
        reads.append(path)
        return get(binding, path)

    monkeypatch.setattr(mb.gitlab, "get", read_metadata)
    result = human(viewer).get(f"/api/v1/projects/{run.project_id}/merge-requests/1/decision")
    assert result.status_code == 200 and result.data["allowed"] is False
    assert result.data["code"] == expected
    assert "/merge_requests/1" in reads
    assert ("/pipelines/101" in reads) == (mode != "fork")
    assert not any("/jobs" in path for path in reads)
    assert not mb.MergeAttempt.objects.exists()


def test_old_pass_cannot_authorize_after_adding_required_python_scanner(broker, settings):
    _, run, user, _, check, _, _ = broker
    settings.CODEQL_CI_PROJECTS = {str(run.project_id)}
    assert any(row["path"].endswith(".py") for row in run.snapshot.manifest)
    decision = human(user).get(f"/api/v1/projects/{run.project_id}/merge-requests/1/decision")
    assert not decision.data["allowed"]
    assert gates.metadata(check.gate)["invalidation_reason"] == "scanner_profile_changed"


@pytest.mark.parametrize("scanner", ["semgrep", "gitleaks", "syft", "grype", "trivy"])
def test_required_static_profile_change_expires_existing_pass(broker, scanner, monkeypatch):
    _, _, _, _, check, _, _ = broker
    gate = check.gate
    if scanner == "trivy":
        gate.inputs["jobs"].append(
            {
                "scanner": "trivy",
                "required": True,
                "profile_sha256": gates.digest(profile.static_job_profile("trivy")),
            }
        )
    assert gates.metadata(gate)["status"] == "pass"
    current = profile.static_job_profile
    monkeypatch.setattr(
        profile,
        "static_job_profile",
        lambda name: (
            {**current(name), "rules_sha256": "b" * 64} if name == scanner else current(name)
        ),
    )
    assert gates.metadata(gate)["invalidation_reason"] == "scanner_profile_changed"


def test_preflight_and_permissions(broker):
    row, run, user, viewer, check, data, config = broker
    prefix = f"/api/v1/projects/{run.project_id}"
    assert human(viewer).get(prefix + "/merge-requests/1/decision").data["allowed"]
    assert (
        human(viewer)
        .post(
            prefix + "/merge-requests/1/merge",
            {"expected_sha": check.context["commit_sha"]},
            format="json",
            HTTP_IDEMPOTENCY_KEY="x",
        )
        .status_code
        == 403
    )
    assert (
        human(user)
        .post(
            prefix + "/merge-requests/1/merge",
            {"expected_sha": check.context["commit_sha"]},
            format="json",
        )
        .status_code
        == 400
    )
    c = APIClient(enforce_csrf_checks=True)
    c.force_login(user)
    assert (
        c.post(
            prefix + "/merge-requests/1/merge",
            {"expected_sha": check.context["commit_sha"]},
            format="json",
            HTTP_IDEMPOTENCY_KEY="x",
        ).status_code
        == 403
    )
    assert not MergeAttempt.objects.exists()
    data["/protected_branches/main"]["push_access_levels"] = [{"access_level": 40}]
    assert (
        human(user).get(prefix + "/merge-requests/1/decision").data["code"]
        == "branch_protection_changed"
    )


@pytest.mark.parametrize(
    "case,code",
    [
        ("expired", "gate_expired"),
        ("changed_sha", "source_sha_changed"),
        ("hold", "security_hold"),
        ("released", "security_context_changed"),
        ("trust", "ci_trust_changed"),
        ("policy", "policy_changed"),
        ("integrity", "gate_integrity_invalid"),
        ("job", "job_not_success"),
        ("job_retried", "gate_missing"),
        ("pipeline", "pipeline_not_success"),
        ("target", "mr_not_eligible"),
        ("disabled", "broker_disabled_or_changed"),
    ],
)
def test_admission_rejections_never_call_put(broker, monkeypatch, case, code):
    row, run, user, _, check, data, config = broker
    if case == "expired":
        GateEvaluation.objects.filter(id=check.gate_id).update(
            expires_at=timezone.now() - timedelta(seconds=1)
        )
    elif case == "changed_sha":
        data["/merge_requests/1"]["sha"] = "e" * 40
    elif case == "hold":
        SecurityHold.objects.create(
            project=run.project,
            created_by=user,
            reason="investigate",
            expires_at=timezone.now() + timedelta(hours=1),
        )
    elif case == "released":
        run.project.security_revision = 2
        run.project.save(update_fields=["security_revision"])
    elif case == "trust":
        row.connection.citrust.revision = 2
        row.connection.citrust.save(update_fields=["revision"])
    elif case == "policy":
        check.policy.document = {}
        check.policy.save(update_fields=["document"])
    elif case == "integrity":
        GateEvaluation.objects.filter(id=check.gate_id).update(input_sha256="0" * 64)
    elif case == "job":
        data["/jobs/12"]["allow_failure"] = True
    elif case == "job_retried":
        data["/pipelines/101/jobs?include_retried=false&per_page=100&page=1"] = [
            dict(data["/jobs/12"], id=13)
        ]
    elif case == "pipeline":
        data["/merge_requests/1"]["head_pipeline"]["status"] = "skipped"
    elif case == "target":
        data["/merge_requests/1"]["target_branch"] = "develop"
    elif case == "disabled":
        row.enabled = False
        row.save(update_fields=["enabled"])

    def remote(b, path, **kw):
        assert kw.get("method", "GET") == "GET"
        return 200, {"id": 21, "state": "active"}

    monkeypatch.setattr(mb, "remote", remote)
    result = mb.execute(user, run.project_id, 1, check.context["commit_sha"], "reject-" + case)
    assert result.status == "rejected" and result.code == code
    assert AuditEvent.objects.filter(action="merge.rejected", resource_id=result.id).exists()


def test_real_separate_hook_transaction_avoids_project_fk_deadlock_and_idempotency(
    broker, monkeypatch
):
    row, run, user, _, check, data, config = broker
    calls = []

    def remote(b, path, **kw):
        if kw.get("method") != "PUT":
            return 200, {"id": 21, "state": "active"}
        calls.append(path)
        attempt = MergeAttempt.objects.get()
        nonce = re.search(r"APPSEC-MERGE [\w-]+ ([\w-]+)", kw["payload"]["merge_commit_message"])[1]

        def consume():
            close_old_connections()
            try:
                return permit(hook_payload(attempt, config, nonce), config).status_code
            finally:
                close_old_connections()

        with ThreadPoolExecutor(1) as pool:
            assert pool.submit(consume).result(timeout=5) == 200
        return 200, {"state": "merged", "merge_commit_sha": "d" * 40}

    monkeypatch.setattr(mb, "remote", remote)
    result = mb.execute(user, run.project_id, 1, check.context["commit_sha"], "merge-one")
    assert result.status == "merged" and result.permit_used_at
    assert (
        mb.execute(user, run.project_id, 1, check.context["commit_sha"], "merge-one").id
        == result.id
    )
    assert len(calls) == 1
    assert "nonce" not in mb.attempt_metadata(result)
    assert (
        AuditEvent.objects.filter(action="merge.hook_authorized", resource_id=result.id).count()
        == 1
    )


def test_unknown_timeout_reconciles_without_another_put(broker, monkeypatch):
    row, run, user, _, check, data, config = broker
    calls = []

    def remote(b, path, **kw):
        if kw.get("method") == "PUT":
            calls.append(path)
            raise requests.Timeout()
        return 200, {"id": 21, "state": "active"}

    monkeypatch.setattr(mb, "remote", remote)
    result = mb.execute(user, run.project_id, 1, check.context["commit_sha"], "timeout")
    assert result.status == "unknown"
    assert (
        mb.execute(user, run.project_id, 1, check.context["commit_sha"], "timeout").status
        == "unknown"
    )
    assert len(calls) == 1
    MergeAttempt.objects.filter(id=result.id).update(deadline=timezone.now() - timedelta(seconds=1))
    result.refresh_from_db()
    assert mb.reconcile(result).code == "expired_without_permit"


def test_hook_invalid_identity_parents_signature_and_nonce_fail_closed(broker):
    row, run, user, _, check, data, config = broker
    authorization = mb.decide(row, run.project, 1)
    nonce = "n" * 43
    attempt = MergeAttempt.objects.create(
        project=run.project,
        broker=row,
        broker_revision=row.revision,
        actor=user,
        mr_iid=1,
        expected_sha=check.context["commit_sha"],
        idempotency_key="hook",
        request_sha256="a" * 64,
        nonce_sha256=hashlib.sha256(nonce.encode()).hexdigest(),
        authorization=authorization,
        gate=check.gate,
        status="armed",
        deadline=timezone.now() + timedelta(seconds=40),
    )
    body = hook_payload(attempt, config, nonce)
    assert permit(body, config, False).status_code == 403
    for changes in [
        {"gl_id": "user-1"},
        {"parents": ["c" * 40, "f" * 40]},
        {"nonce": "x" * 43},
        {"ref": "refs/heads/other"},
        {"protocol": "ssh"},
        {"new_sha": None},
        {"attempt_id": "invalid"},
    ]:
        assert permit({**body, **changes}, config).status_code == 403
    assert permit(body, config).status_code == 200
    assert permit({**body, "new_sha": "e" * 40}, config).status_code == 403
    assert permit(body, config).status_code == 200
    assert AuditEvent.objects.filter(action="merge.hook_authorized").count() == 1
    run.project.security_revision += 1
    run.project.save(update_fields=["security_revision"])
    assert permit(body, config).status_code == 403


def test_lost_local_commit_preserves_hook_receipt_and_reconciles(broker, monkeypatch):
    from django.db import DatabaseError

    row, run, user, _, check, data, config = broker
    original = AuditEvent.objects.create

    def audit(**kwargs):
        if kwargs.get("action") == "merge.completed":
            raise DatabaseError("lost local commit")
        return original(**kwargs)

    monkeypatch.setattr(AuditEvent.objects, "create", audit)
    calls = []

    def remote(b, path, **kw):
        if kw.get("method") != "PUT":
            return 200, {"id": 21, "state": "active"}
        calls.append(path)
        attempt = MergeAttempt.objects.get()
        nonce = re.search(r"APPSEC-MERGE [\w-]+ ([\w-]+)", kw["payload"]["merge_commit_message"])[1]

        def consume():
            close_old_connections()
            try:
                assert permit(hook_payload(attempt, config, nonce), config).status_code == 200
            finally:
                close_old_connections()

        with ThreadPoolExecutor(1) as pool:
            pool.submit(consume).result(timeout=5)
        data["/merge_requests/1"].update(state="merged", merge_commit_sha="d" * 40)
        return 200, {"state": "merged", "merge_commit_sha": "d" * 40}

    monkeypatch.setattr(mb, "remote", remote)
    result = mb.execute(user, run.project_id, 1, check.context["commit_sha"], "lost-commit")
    assert result.status == "unknown" and result.code == "local_commit_unconfirmed"
    result.refresh_from_db()
    assert result.permit_used_at
    reconciled = mb.execute(user, run.project_id, 1, check.context["commit_sha"], "lost-commit")
    assert (
        reconciled.status == "merged" and reconciled.code == "merged_reconciled" and len(calls) == 1
    )


def test_security_hold_waits_for_inflight_merge_admission(broker, monkeypatch):
    import threading

    row, run, user, _, check, data, config = broker
    from django.contrib.auth import get_user_model

    approver = get_user_model().objects.create_user(username="concurrent-security")
    Membership.objects.create(project=run.project, user=approver, role="security_approver")
    pool = ThreadPoolExecutor(2)
    hold_future = None
    started = threading.Event()

    def install_hold():
        close_old_connections()
        started.set()
        try:
            return (
                human(approver)
                .post(
                    f"/api/v1/projects/{run.project_id}/security-holds",
                    {
                        "reason": "Concurrent investigation",
                        "expires_at": (timezone.now() + timedelta(hours=1)).isoformat(),
                    },
                    format="json",
                )
                .status_code
            )
        finally:
            close_old_connections()

    def remote(b, path, **kw):
        nonlocal hold_future
        if kw.get("method") != "PUT":
            return 200, {"id": 21, "state": "active"}
        hold_future = pool.submit(install_hold)
        assert started.wait(timeout=2)
        assert not hold_future.done()
        attempt = MergeAttempt.objects.get()
        nonce = re.search(r"APPSEC-MERGE [\w-]+ ([\w-]+)", kw["payload"]["merge_commit_message"])[1]

        def consume():
            close_old_connections()
            try:
                return permit(hook_payload(attempt, config, nonce), config).status_code
            finally:
                close_old_connections()

        assert pool.submit(consume).result(timeout=5) == 200
        assert not hold_future.done()
        return 200, {"state": "merged", "merge_commit_sha": "d" * 40}

    monkeypatch.setattr(mb, "remote", remote)
    try:
        result = mb.execute(user, run.project_id, 1, check.context["commit_sha"], "ordered-merge")
        assert result.status == "merged" and hold_future.result(timeout=5) == 201
        assert SecurityHold.objects.filter(project=run.project).count() == 1
    finally:
        pool.shutdown(wait=True)
