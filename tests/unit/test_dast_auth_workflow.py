import copy
import json
from pathlib import Path

import pytest

from services.dast.auth_workflow import AuthWorkflowFailure, validate_auth_recipe
from services.dast.workflow import select
from services.dast.zap_wrapper import Boundary

RECIPE = json.loads(Path("tests/fixtures/dast/api-auth-workflow.json").read_text())


@pytest.fixture
def transport(monkeypatch):
    from services.dast import zap_wrapper

    state = {
        "calls": [],
        "generation": 0,
        "now": 1000,
        "wrong_identity": False,
        "missing_token": False,
        "bad_password": False,
    }

    class TLS:
        def __init__(self, *_):
            pass

        def load_verify_locations(self, **_):
            pass

    class Response:
        def __init__(self, status, body, headers=()):
            self.status = status
            self.body = json.dumps(body).encode()
            self.headers = list(headers)

        def read(self, _):
            return self.body

        def getheaders(self):
            return self.headers

    class Connection:
        def __init__(self, host, port, **_):
            assert host == "appsec-target" and port == 8443

        def request(self, method, path, headers, body):
            state["calls"].append(
                {"method": method, "path": path, "headers": headers, "body": body}
            )
            if path == "/api/challenge":
                self.response = Response(200, {"nonce": "nonce-secret"})
            elif path == "/api/login":
                payload = json.loads(body)
                assert payload["nonce"] == "nonce-secret"
                assert payload["username"] == "dast-user"
                assert payload["password"] == "credential-secret"
                if state["bad_password"]:
                    self.response = Response(401, {"error": "login_denied"})
                    return
                state["generation"] += 1
                token = "token-secret-" + str(state["generation"])
                self.response = Response(
                    200,
                    {} if state["missing_token"] else {"access_token": token},
                    [("Set-Cookie", "session=" + token + "; Path=/; Secure; HttpOnly")],
                )
            elif path == "/api/me":
                expected = "token-secret-" + str(state["generation"])
                assert (
                    headers.get("Authorization") == "Bearer " + expected
                    or headers.get("Cookie") == "session=" + expected
                )
                self.response = Response(
                    200, {"user": "wrong-user" if state["wrong_identity"] else "dast-user"}
                )
            else:
                self.response = Response(200, {"ok": True})

        def getresponse(self):
            return self.response

        def close(self):
            pass

    monkeypatch.setattr(zap_wrapper.ssl, "SSLContext", TLS)
    monkeypatch.setattr(zap_wrapper.http.client, "HTTPSConnection", Connection)
    monkeypatch.setattr(zap_wrapper.time, "sleep", lambda _: None)
    monkeypatch.setattr(zap_wrapper.time, "time", lambda: state["now"])
    return state


def make_boundary(recipe=None):
    recipe = copy.deepcopy(recipe or RECIPE)
    return Boundary(
        {
            "origin": "https://appsec-target:8443",
            "mode": "healthcheck",
            "tls_ca_pem": "fixture-ca",
            "paths": ["/"],
            "max_rps": 5,
            "auth": {
                "type": "workflow",
                "recipe": recipe,
                "secret_variables": {"username": "dast-user", "password": "credential-secret"},
                "verify_path": recipe["verify"]["path"],
                "identity_field": recipe["verify"]["identity_field"],
                "expected": recipe["verify"]["expected"],
            },
        }
    )


def test_bearer_login_nonce_verification_injection_and_redacted_evidence(transport):
    boundary = make_boundary()
    boundary.login()
    assert boundary.auth["value"] == "token-secret-1"
    boundary.fetch("/business", "POST", body=b"{}")
    assert transport["calls"][-1]["headers"]["Authorization"] == "Bearer token-secret-1"
    evidence = boundary.auth_health()["auth_workflow"]
    assert evidence["verified"] is True and evidence["refreshes"] == 0
    assert all(s["outcome"] == "passed" for s in evidence["steps"])
    for secret in ["credential-secret", "nonce-secret", "token-secret-1"]:
        assert secret not in json.dumps(evidence)
    assert "accessToken" not in boundary.auth_profile["recipe"]["variables"]


def test_cookie_extraction_login_and_injection(transport):
    recipe = copy.deepcopy(RECIPE)
    recipe["steps"][-1]["extract"] = {"session": {"source": "cookie", "cookie": "session"}}
    recipe["result"] = {"type": "cookie", "variable": "session", "cookie_name": "session"}
    boundary = make_boundary(recipe)
    boundary.login()
    boundary.fetch("/business")
    assert transport["calls"][-1]["headers"]["Cookie"] == "session=token-secret-1"
    assert boundary.auth_health()["auth_workflow"]["verified"]


@pytest.mark.parametrize(
    ("flag", "code"),
    [
        ("wrong_identity", "auth_identity_mismatch"),
        ("missing_token", "auth_workflow_failed"),
        ("bad_password", "auth_workflow_failed"),
    ],
)
def test_auth_failure_never_sends_business_request_and_is_sanitized(transport, flag, code):
    transport[flag] = True
    boundary = make_boundary()
    with pytest.raises(AuthWorkflowFailure) as caught:
        boundary.login()
    # Missing token fails the preceding exists assertion in this particular recipe.
    assert caught.value.code == code
    assert not caught.value.health["auth_verified"]
    assert not caught.value.health["auth_workflow"]["verified"]
    assert all("secret" not in str(v) for v in [str(caught.value), json.dumps(caught.value.health)])
    with pytest.raises(AuthWorkflowFailure):
        boundary.fetch("/business", "DELETE")
    assert not any(c["path"] == "/business" for c in transport["calls"])


def test_missing_extracted_token_without_assertion_has_precise_code(transport):
    transport["missing_token"] = True
    recipe = copy.deepcopy(RECIPE)
    recipe["steps"][-1]["assertions"] = []
    with pytest.raises(AuthWorkflowFailure, match="auth_token_missing"):
        make_boundary(recipe).login()


def test_refresh_is_bounded_and_does_not_replay_business_request(transport):
    recipe = copy.deepcopy(RECIPE)
    recipe["session_ttl_seconds"] = 10
    recipe["max_refreshes"] = 1
    boundary = make_boundary(recipe)
    boundary.login()
    boundary.fetch("/business", "POST", body=b"{}")
    transport["now"] += 9
    boundary.identity()
    assert boundary.auth["value"] == "token-secret-2"
    assert boundary.auth_health()["auth_workflow"]["refreshes"] == 1
    transport["now"] += 9
    with pytest.raises(AuthWorkflowFailure, match="auth_refresh_exhausted"):
        boundary.identity()
    with pytest.raises(AuthWorkflowFailure, match="auth_refresh_exhausted"):
        boundary.identity(True)  # Final engine health check retains the original failure.
    assert len([c for c in transport["calls"] if c["path"] == "/business"]) == 1


def test_unauthenticated_boundary_cannot_be_used_before_login(transport):
    with pytest.raises(AuthWorkflowFailure):
        make_boundary().fetch("/business")
    assert not transport["calls"]


def test_recipe_validation_no_fixed_token_origin_override_or_secret_overwrite():
    assert validate_auth_recipe(RECIPE) == RECIPE
    for transform in [
        lambda r: r["result"].update(variable="password"),
        lambda r: r["steps"][0].update(path="https://outside.invalid/"),
        lambda r: r["variables"].update(password="literal"),
        lambda r: r.update(max_refreshes=99),
        lambda r: r["steps"][-1]["extract"].update(password={"source": "json", "pointer": "/id"}),
    ]:
        recipe = copy.deepcopy(RECIPE)
        transform(recipe)
        with pytest.raises(ValueError):
            validate_auth_recipe(recipe)


def test_cookie_rejects_ambiguous_and_cross_domain_values():
    selector = {"source": "cookie", "cookie": "session"}
    for headers in [
        [("Set-Cookie", "session=a; Domain=outside.invalid")],
        [("Set-Cookie", "session=a"), ("Set-Cookie", "session=b")],
    ]:
        with pytest.raises(LookupError):
            select(selector, headers, b"")


def test_reflected_alerts_redact_all_sessions_and_nonce_after_rotation(transport):
    recipe = copy.deepcopy(RECIPE)
    recipe["session_ttl_seconds"] = 10
    boundary = make_boundary(recipe)
    boundary.login()
    transport["now"] += 9
    boundary.identity()
    alerts = [
        {
            "evidence": "credential-secret nonce-secret token-secret-1 token-secret-2",
            "instances": [{"request": "Authorization: Bearer token-secret-1"}],
        }
    ]
    redacted = boundary.redact_alerts(alerts)
    assert "secret" not in json.dumps(redacted)
    assert redacted[0]["instances"][0]["request"] == "Authorization: Bearer [REDACTED]"
    # Redaction must not change receipt fields, even when credentials match protocol words.
    boundary.remember_secrets("GET")
    assert boundary.auth_health()["auth_workflow"]["steps"][0]["method"] == "GET"
