"""Exercise the actual loopback callback, PKCE exchange and signed OIDC identity."""

import base64
import hashlib
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
import requests
from joserfc import jwt
from joserfc.jwk import RSAKey

from services.dast.oidc_session import authorize


@pytest.mark.parametrize("wrong_identity", [False, True])
def test_target_oidc_login(wrong_identity):
    signing = RSAKey.generate_key(2048, parameters={"kid": "fixture"})
    params = {}

    class Provider(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def send_json(self, data):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(data).encode())

        def do_GET(self):
            if self.path.endswith("/jwks"):
                self.send_json({"keys": [signing.as_dict()]})
            else:
                self.send_json(
                    {
                        "issuer": issuer,
                        "authorization_endpoint": issuer + "/auth",
                        "token_endpoint": issuer + "/token",
                        "jwks_uri": issuer + "/jwks",
                    }
                )

        def do_POST(self):
            form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
            assert form["code"] == ["one-time"]
            challenge = hashlib.sha256(form["code_verifier"][0].encode()).digest()
            assert (
                base64.urlsafe_b64encode(challenge).decode().rstrip("=")
                == params["code_challenge"][0]
            )
            now = int(time.time())
            token = jwt.encode(
                {"alg": "RS256", "kid": "fixture"},
                {
                    "iss": issuer,
                    "aud": "target-client",
                    "sub": "user-b" if wrong_identity else "user-a",
                    "iat": now,
                    "exp": now + 120,
                    "nonce": params["nonce"][0],
                },
                signing,
            )
            self.send_json(
                {
                    "token_type": "bearer",
                    "expires_in": 120,
                    "access_token": "fixture-access",
                    "id_token": token,
                }
            )

    server = ThreadingHTTPServer(("127.0.0.1", 0), Provider)
    issuer = "http://127.0.0.1:" + str(server.server_port)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    def open_browser(url):
        params.update(parse_qs(urlsplit(url).query))
        url = (
            params["redirect_uri"][0]
            + "?"
            + urlencode({"state": params["state"][0], "code": "one-time"})
        )
        threading.Thread(
            target=requests.get, args=(url,), kwargs={"timeout": 5}, daemon=True
        ).start()
        return True

    try:
        profile = {"issuer": issuer, "client_id": "target-client", "subject": "user-a"}
        if wrong_identity:
            with pytest.raises(Exception, match="sub|identity"):
                authorize(profile, port, open_browser)
        else:
            assert authorize(profile, port, open_browser)["value"] == "fixture-access"
    finally:
        server.shutdown()
        server.server_close()
