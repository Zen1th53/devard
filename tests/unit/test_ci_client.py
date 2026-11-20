import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "appsec_gate", Path("integrations/gitlab/appsec_gate.py")
)
ci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci)


def env():
    return dict(
        CI_PIPELINE_SOURCE="push",
        CI_COMMIT_REF_PROTECTED="true",
        CI_SERVER_URL="https://gitlab.example.invalid",
        CI_PROJECT_ID="7",
        CI_PIPELINE_ID="101",
        CI_COMMIT_REF_NAME="main",
        CI_COMMIT_SHA="a" * 40,
        APPSEC_API_URL="https://appsec.example.invalid",
        APPSEC_CI_TOKEN="asoc_ci_" + "a" * 43,
        APPSEC_CI_TIMEOUT="5",
    )


def result(status="pending"):
    return dict(
        id="11111111-1111-4111-8111-111111111111",
        project_id="22222222-2222-4222-8222-222222222222",
        context=ci.context_from_env(env()),
        policy_sha256="b" * 64,
        status=status,
        run_id="r",
        gate_id="g",
        expires_at="2099-01-01T00:00:00Z",
    )


@pytest.mark.parametrize("status,code", [("pass", 0), ("fail", 1), ("error", 1), ("expired", 1)])
def test_client_exits_success_only_for_pass(tmp_path, monkeypatch, status, code):
    monkeypatch.chdir(tmp_path)
    responses = iter([result(), result(status)])
    monkeypatch.setattr(ci, "request", lambda *a, **kw: next(responses))
    assert ci.run(env()) == code
    assert (tmp_path / "appsec-gate.json").exists()
    assert env()["APPSEC_CI_TOKEN"] not in (tmp_path / "appsec-gate.json").read_text()


@pytest.mark.parametrize(
    "changes",
    [
        {"CI_PIPELINE_SOURCE": "merge_request_event"},
        {"CI_COMMIT_TAG": "v1"},
        {"CI_COMMIT_REF_PROTECTED": "false"},
        {"CI_COMMIT_SHA": "bad"},
    ],
)
def test_unsupported_context_never_calls_api(monkeypatch, changes):
    def fail(*a, **kw):
        pytest.fail("network called")

    monkeypatch.setattr(ci, "request", fail)
    with pytest.raises(ci.Failure):
        ci.run({**env(), **changes})


def test_wrong_sha_policy_and_check_id_fail_closed():
    expected = ci.context_from_env(env())
    changed = result("pass")
    changed["context"] = {**expected, "commit_sha": "c" * 40}
    with pytest.raises(ci.Failure):
        ci.validate(changed, expected)
    with pytest.raises(ci.Failure):
        ci.validate(result("pass"), expected, policy_hash="d" * 64)
    with pytest.raises(ci.Failure):
        ci.validate(result("pass"), expected, check_id="wrong")
    incomplete = result("pass")
    incomplete["gate_id"] = None
    with pytest.raises(ci.Failure):
        ci.validate(incomplete, expected)


def test_timeout_and_http_errors_never_succeed(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    ticks = iter([0, 6])
    monkeypatch.setattr(ci.time, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(ci, "request", lambda *a, **kw: result())
    with pytest.raises(ci.Failure, match="timeout"):
        ci.run(env())
    assert not (tmp_path / "appsec-gate.json").exists()

    def rejected(*a, **kw):
        raise ci.Failure("HTTP 401")

    monkeypatch.setattr(ci.time, "monotonic", lambda: 0)
    monkeypatch.setattr(ci, "request", rejected)
    with pytest.raises(ci.Failure):
        ci.run(env())


@pytest.mark.parametrize(
    "url",
    [
        "http://public.example",
        "https://user:pass@host",
        "https://host/path",
        "https://host?token=x",
    ],
)
def test_origins_and_redirects_cannot_leak_tokens(url):
    with pytest.raises(ci.Failure):
        ci.origin(url)
    assert ci.NoRedirect().redirect_request(None, None, None, None, None, None) is None


def test_expired_pass_is_rejected_locally():
    stale = result("pass")
    stale["expires_at"] = "2000-01-01T00:00:00Z"
    with pytest.raises(ci.Failure, match="Expired"):
        ci.validate(stale, ci.context_from_env(env()))


def test_oidc_mr_client_uses_project_scoped_endpoints_and_exact_context(tmp_path, monkeypatch):
    values = {
        **env(),
        "APPSEC_OIDC_TOKEN": "signed-job-token." + "a" * 150,
        "APPSEC_PROJECT_ID": "22222222-2222-4222-8222-222222222222",
        "CI_PIPELINE_SOURCE": "merge_request_event",
        "CI_COMMIT_REF_PROTECTED": "false",
        "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME": "feature/test",
        "CI_MERGE_REQUEST_TARGET_BRANCH_NAME": "main",
        "CI_MERGE_REQUEST_IID": "4",
    }
    context = ci.context_from_env(values)
    assert (
        context["mr_iid"] == 4
        and context["source"] == "merge_request_event"
        and context["ref"] == "feature/test"
    )
    paths = []

    def request(base, token, path, payload=None, timeout=20):
        paths.append(path)
        return {
            **result("pending" if payload else "pass"),
            "context": {**context, "target_sha": "c" * 40},
        }

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(ci, "request", request)
    assert ci.run(values) == 0
    assert paths[0] == "/ci/projects/" + values["APPSEC_PROJECT_ID"] + "/checks"
    assert paths[1].startswith(paths[0] + "/")
    assert values["APPSEC_OIDC_TOKEN"] not in (tmp_path / "appsec-gate.json").read_text()


def test_oidc_protected_tag_uses_exact_tag_kind():
    values = {
        **env(),
        "APPSEC_OIDC_TOKEN": "signed." + "a" * 150,
        "CI_COMMIT_TAG": "v1.0.0",
        "CI_COMMIT_REF_NAME": "v1.0.0",
    }
    context = ci.context_from_env(values)
    assert context["ref_type"] == "tag" and context["ref"] == "v1.0.0"
    with pytest.raises(ci.Failure):
        ci.context_from_env({**values, "CI_COMMIT_REF_PROTECTED": "false"})


def test_mr_target_capture_is_required_and_pinned_and_unsafe_modes_rejected():
    values = {
        **env(),
        "APPSEC_OIDC_TOKEN": "signed." + "a" * 150,
        "CI_PIPELINE_SOURCE": "merge_request_event",
        "CI_COMMIT_REF_PROTECTED": "false",
        "CI_MERGE_REQUEST_SOURCE_BRANCH_NAME": "feature/test",
        "CI_MERGE_REQUEST_TARGET_BRANCH_NAME": "main",
        "CI_MERGE_REQUEST_IID": "1",
    }
    context = ci.context_from_env(values)
    with pytest.raises(ci.Failure, match="target SHA"):
        ci.validate({**result(), "context": context}, context)
    captured = {**context, "target_sha": "c" * 40}
    assert ci.validate({**result(), "context": captured}, context)["context"] == captured
    with pytest.raises(ci.Failure):
        ci.validate({**result(), "context": {**captured, "target_sha": "d" * 40}}, captured)
    for mode in ["merged_result", "merge_train"]:
        with pytest.raises(ci.Failure):
            ci.context_from_env({**values, "CI_MERGE_REQUEST_EVENT_TYPE": mode})
