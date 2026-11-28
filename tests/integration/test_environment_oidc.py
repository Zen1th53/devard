import base64
import hashlib
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from core.environment_models import Environment, EnvironmentOIDCChallenge
from core.models import AuditEvent, Membership
from django.utils import timezone
from joserfc import jwt
from joserfc.jwk import RSAKey
from rest_framework.test import APIClient

from services.dast.oidc_session import session_path
from tests.integration.test_dast import client
from tests.integration.test_dast import target as target
from tests.integration.test_environments import setup as setup
from tests.integration.test_execution import job as job

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture
def provider():
    key = RSAKey.generate_key(2048, parameters={"kid": "test-oidc"})
    state = {"authorization": {}, "claims": {}, "tokens": {}, "exchanges": 0}

    class Provider(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send_json(self, body):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(body).encode())

        def do_GET(self):
            if self.path.endswith("/jwks"):
                self.send_json({"keys": [key.as_dict()]})
            else:
                self.send_json(
                    {
                        "issuer": issuer,
                        "authorization_endpoint": issuer + "/authorize",
                        "token_endpoint": issuer + "/token",
                        "jwks_uri": issuer + "/jwks",
                    }
                )

        def do_POST(self):
            form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
            state["exchanges"] += 1
            challenge = (
                base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"][0].encode()).digest())
                .decode()
                .rstrip("=")
            )
            assert challenge == state["authorization"]["code_challenge"][0]
            assert form["redirect_uri"] == state["authorization"]["redirect_uri"]
            assert form["code"] == ["code-for-one-session"]
            now = int(time.time())
            claims = {
                "iss": issuer,
                "aud": "target-client",
                "sub": "expected-user",
                "iat": now,
                "exp": now + 120,
                "nonce": state["authorization"]["nonce"][0],
                **state["claims"],
            }
            signed = jwt.encode({"alg": "RS256", "kid": "test-oidc"}, claims, key)
            self.send_json(
                {
                    "token_type": "bearer",
                    "expires_in": 120,
                    "access_token": "private-app-access-token",
                    "id_token": signed,
                    **state["tokens"],
                }
            )

    server = ThreadingHTTPServer(("127.0.0.1", 0), Provider)
    issuer = "http://127.0.0.1:" + str(server.server_port)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield issuer, state
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def oidc(setup, provider, settings):
    s = setup
    issuer, state = provider
    settings.ENVIRONMENT_OIDC_CALLBACK_URL = (
        "http://127.0.0.1:5173/api/v1/environments/oidc/callback"
    )
    cfg = json.loads(settings.DAST_CONFIG_PATH.read_text())
    cfg["networks"]["fixture"]["auth"]["interactive-oidc"] = {
        "type": "oidc",
        "issuer": issuer,
        "client_id": "target-client",
        "subject": "expected-user",
        "verify_path": "/private",
        "identity_field": "user",
        "expected": "fixture",
    }
    settings.DAST_CONFIG_PATH.write_text(json.dumps(cfg))
    endpoint = s["ep"] + "/" + s["id"]
    edited = s["owner"].put(
        endpoint,
        {
            "revision": 1,
            "reason": "Configure app OIDC",
            "origin": "https://appsec-target:8443",
            "auth_ref": "interactive-oidc",
            "application": {"image": "sha256:" + "a" * 64, "port": 8443},
        },
        format="json",
    )
    assert edited.status_code == 200, edited.data
    return {**s, "endpoint": endpoint, "provider_state": state}


def begin(s):
    response = s["owner"].post(s["endpoint"] + "/oidc/begin", {"revision": 2}, format="json")
    assert response.status_code == 200, response.data
    params = parse_qs(urlsplit(response.data["authorization_url"]).query)
    s["provider_state"]["authorization"] = params
    assert params["code_challenge_method"] == ["S256"] and params["prompt"] == ["login"]
    assert "code_verifier" not in params
    return "/api/v1/environments/oidc/callback?" + urlencode(
        {"state": params["state"][0], "code": "code-for-one-session"}
    )


def test_real_pkce_exchange_private_session_and_single_use_callback(oidc, settings):
    s = oidc
    before = s["owner"].get(s["endpoint"] + "/oidc-session")
    assert (
        before.data["configured"] and before.data["can_login"] and not before.data["session_valid"]
    )
    callback = begin(s)
    result = s["owner"].get(callback)
    assert result.status_code == 200, result.content
    assert result["Cache-Control"] == "no-store"
    assert b"private-app-access-token" not in result.content
    status = s["owner"].get(s["endpoint"] + "/oidc-session")
    assert status.data["session_valid"] and status.data["expires_at"] > time.time()
    assert "private-app-access-token" not in json.dumps(status.data)
    env = Environment.objects.get(target_id=s["id"])
    path = session_path(settings.DAST_CONFIG_PATH, env.target.network_ref, env.target.auth_ref)
    stored = json.loads(path.read_text())
    assert stored["target_revision"] == 2 and stored["value"] == "private-app-access-token"
    assert path.stat().st_mode & 0o077 == 0
    challenge = EnvironmentOIDCChallenge.objects.get()
    assert challenge.consumed_at and challenge.verifier == challenge.nonce == ""
    assert AuditEvent.objects.filter(action="environment.oidc_authenticated").count() == 1
    assert s["owner"].get(callback).status_code == 403
    assert s["provider_state"]["exchanges"] == 1
    changed = s["owner"].put(
        s["endpoint"],
        {"revision": 2, "reason": "Change approved API scope", "max_rps": 2},
        format="json",
    )
    assert changed.status_code == 200
    assert not s["owner"].get(s["endpoint"] + "/oidc-session").data["session_valid"]


@pytest.mark.parametrize(
    "claim,value",
    [
        ("iss", "https://wrong.invalid"),
        ("aud", "different-client"),
        ("sub", "different-user"),
        ("exp", 1),
        ("iat", 9999999999),
        ("nonce", "wrong-nonce"),
    ],
)
def test_claims_are_verified_before_storing_target_session(oidc, claim, value):
    s = oidc
    callback = begin(s)
    s["provider_state"]["claims"][claim] = value
    response = s["owner"].get(callback)
    assert response.status_code == 403, response.content
    assert not s["owner"].get(s["endpoint"] + "/oidc-session").data["session_valid"]
    assert not AuditEvent.objects.filter(action="environment.oidc_authenticated").exists()


def test_state_browser_user_and_revision_fencing(oidc):
    s = oidc
    callback = begin(s)
    assert (
        s["owner"]
        .get("/api/v1/environments/oidc/callback?state=" + "x" * 43 + "&code=code-for-one-session")
        .status_code
        == 403
    )
    other_browser = client(s["user"])
    assert other_browser.get(callback).status_code == 403
    assert client(s["approver"]).get(callback).status_code == 403
    assert s["provider_state"]["exchanges"] == 0
    edited = s["owner"].put(
        s["endpoint"],
        {"revision": 2, "reason": "Revision changed while logging in", "max_rps": 3},
        format="json",
    )
    assert edited.status_code == 200
    assert s["owner"].get(callback).status_code == 403
    assert s["provider_state"]["exchanges"] == 0


def test_permission_revocation_expired_state_and_new_attempt(oidc):
    s = oidc
    callback = begin(s)
    row = EnvironmentOIDCChallenge.objects.get()
    row.expires_at = timezone.now()
    row.save()
    assert s["owner"].get(callback).status_code == 403
    callback = begin(s)
    Membership.objects.filter(
        project=s["run"].project, user=s["user"], role="security_analyst"
    ).delete()
    assert s["owner"].get(callback).status_code == 403
    assert not s["owner"].get(s["endpoint"] + "/oidc-session").data["can_login"]
    assert (
        s["owner"].post(s["endpoint"] + "/oidc/begin", {"revision": 2}, format="json").status_code
        == 403
    )
    assert s["provider_state"]["exchanges"] == 0


def test_cross_project_access_and_callback_explicit_configuration(oidc, settings):
    s = oidc
    outsider = APIClient()
    assert outsider.post(
        s["endpoint"] + "/oidc/begin", {"revision": 2}, format="json"
    ).status_code in [401, 403]
    from django.contrib.auth import get_user_model

    unrelated = get_user_model().objects.create_user(username="other-project-user")
    assert client(unrelated).get(s["endpoint"] + "/oidc-session").status_code == 404
    assert (
        client(unrelated)
        .post(s["endpoint"] + "/oidc/begin", {"revision": 2}, format="json")
        .status_code
        == 404
    )
    settings.ENVIRONMENT_OIDC_CALLBACK_URL = "https://app.example.test/wrong/callback"
    assert (
        s["owner"].post(s["endpoint"] + "/oidc/begin", {"revision": 2}, format="json").status_code
        == 400
    )


def test_existing_destination_cannot_offer_login_before_scope_approval(oidc):
    s = oidc
    env = Environment.objects.get(pk=s['id'])
    env.template.mode = 'existing'
    env.template.save(update_fields=['mode'])
    before = s['owner'].get(s['endpoint'] + '/oidc-session')
    assert before.status_code == 200
    assert before.data['configured'] is True
    assert before.data['can_login'] is False
    denied = s['owner'].post(s['endpoint'] + '/oidc/begin', {'revision': 2}, format='json')
    assert denied.status_code == 400
    assert s['provider_state']['exchanges'] == 0
    assert not EnvironmentOIDCChallenge.objects.filter(environment=env).exists()
