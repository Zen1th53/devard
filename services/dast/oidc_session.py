"""Acquire a short-lived access token for a single approved DAST target interactively."""

import argparse
import hashlib
import json
import os
import secrets
import tempfile
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import requests
from authlib.integrations.requests_client import OAuth2Session
from authlib.oidc.core import CodeIDToken
from joserfc import jwt
from joserfc.jwk import KeySet


def session_path(config_path, network, ref):
    key = hashlib.sha256(json.dumps([network, ref]).encode()).hexdigest()
    return config_path.parent / ("dast-session-" + key + ".json")


def metadata_url(issuer, endpoint):
    origin = urlsplit(issuer)
    parsed = urlsplit(endpoint)
    if (
        origin.scheme not in {"https", "http"}
        or (origin.scheme == "http" and origin.hostname != "127.0.0.1")
        or parsed.username
        or parsed.password
        or parsed.fragment
        or parsed.query
        or (parsed.scheme, parsed.netloc) != (origin.scheme, origin.netloc)
    ):
        raise ValueError("Unexpected issuer endpoint")
    return endpoint


def get_json(url):
    response = requests.get(url, timeout=10, allow_redirects=False)
    if response.status_code != 200:
        raise ValueError("Issuer unavailable")
    return response.json()


def authorize(profile, port, open_browser=webbrowser.open):
    issuer, client_id, auth, token, jwks = discover(profile)
    redirect = f"http://127.0.0.1:{port}/callback"
    oauth = OAuth2Session(
        client_id,
        scope="openid",
        redirect_uri=redirect,
        token_endpoint_auth_method="none",
        code_challenge_method="S256",
    )
    verifier, nonce = secrets.token_urlsafe(64), secrets.token_urlsafe(32)
    url, state = oauth.create_authorization_url(auth, nonce=nonce, code_verifier=verifier)
    codes = []

    class Callback(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            parsed = urlsplit(self.path)
            query = parse_qs(parsed.query)
            ok = (
                parsed.path == "/callback"
                and self.headers.get("Host") == f"127.0.0.1:{port}"
                and query.get("state") == [state]
                and len(query.get("code", [])) == 1
            )
            self.send_response(200 if ok else 400)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if ok:
                codes.append(query["code"][0])
                self.wfile.write(b"Sign-in complete. You may close this tab.")

    with HTTPServer(("127.0.0.1", port), Callback) as server:
        server.timeout = 1
        if not open_browser(url):
            raise ValueError("Could not open browser")
        deadline = time.monotonic() + 180
        while not codes and time.monotonic() < deadline:
            server.handle_request()
    if not codes:
        raise ValueError("Login expired")
    tokens = oauth.fetch_token(
        token,
        code=codes[0],
        code_verifier=verifier,
        grant_type="authorization_code",
        timeout=10,
        allow_redirects=False,
    )
    return verify_tokens(tokens, profile, nonce, jwks)


def discover(profile):
    issuer = profile.get("issuer")
    client_id = profile.get("client_id")
    subject = profile.get("subject")
    if (
        not isinstance(issuer, str)
        or not isinstance(client_id, str)
        or not 1 <= len(client_id) <= 255
        or not isinstance(subject, str)
        or not 1 <= len(subject) <= 255
    ):
        raise ValueError("OIDC issuer, client id and expected subject are required")
    metadata = get_json(
        metadata_url(issuer, issuer.rstrip("/") + "/.well-known/openid-configuration")
    )
    if not isinstance(metadata, dict) or metadata.get("issuer") != issuer:
        raise ValueError("Unrecognized issuer")
    endpoints = [
        metadata_url(issuer, metadata[key])
        for key in ("authorization_endpoint", "token_endpoint", "jwks_uri")
    ]
    return issuer, client_id, *endpoints


def verify_tokens(tokens, profile, nonce, jwks):
    issuer, client_id = profile["issuer"], profile["client_id"]
    if (
        not isinstance(tokens, dict)
        or not isinstance(tokens.get("id_token"), str)
        or not 1 <= len(tokens["id_token"]) <= 16384
        or not isinstance(tokens.get("token_type"), str)
        or not isinstance(tokens.get("access_token"), str)
        or not 1 <= len(tokens["access_token"]) <= 4096
        or any(char in tokens["access_token"] for char in ("\r", "\n", "\x00"))
    ):
        raise ValueError("Invalid OIDC token response")
    decoded = jwt.decode(
        tokens["id_token"], KeySet.import_key_set(get_json(jwks)), algorithms=["RS256"]
    )
    claims = CodeIDToken(
        decoded.claims,
        decoded.header,
        options={
            "iss": {"essential": True, "value": issuer},
            "aud": {"essential": True, "value": client_id},
            "sub": {"essential": True, "value": profile["subject"]},
            "exp": {"essential": True},
            "iat": {"essential": True},
            "nonce": {"essential": True, "value": nonce},
        },
        params={"client_id": client_id, "nonce": nonce, "access_token": tokens["access_token"]},
    )
    if (
        type(claims.get("exp")) is not int
        or type(claims.get("iat")) is not int
        or claims["iat"] > time.time() + 30
    ):
        raise ValueError("Invalid OIDC token timestamps")
    claims.validate(leeway=0)
    if (
        claims["sub"] != profile["subject"]
        or claims["iss"] != issuer
        or tokens.get("token_type", "").lower() != "bearer"
        or not 0 < len(tokens["access_token"]) <= 4096
    ):
        raise ValueError("Unexpected session identity")
    ttl = tokens.get("expires_in")
    if type(ttl) is not int or not 0 < ttl <= 86400:
        raise ValueError("Invalid OIDC token expiry")
    expires = min(int(claims["exp"]), int(time.time()) + ttl)
    if expires <= time.time():
        raise ValueError("Session expired")
    return {"value": tokens["access_token"], "expires_at": expires}


def profile_id(binding, profile):
    return hashlib.sha256(
        json.dumps([binding["project_id"], binding["origin"], profile], sort_keys=True).encode()
    ).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("network")
    parser.add_argument("auth_ref")
    parser.add_argument("--config", type=Path, default=Path(".local/dast.json"))
    parser.add_argument("--port", type=int, default=18731)
    args = parser.parse_args()
    info = args.config.stat()
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise SystemExit("Operator config must have private permissions")
    networks = json.loads(args.config.read_text())["networks"]
    if args.network not in networks:
        raise SystemExit(
            "Network is not in this operator file. For a DB-managed environment, use its OIDC sign-in button in ASOC; do not substitute another network reference."
        )
    binding = networks[args.network]
    profile = binding["auth"][args.auth_ref]
    if profile["type"] != "oidc" or not binding["origin"].startswith("https://"):
        raise SystemExit("Select a configured HTTPS OIDC profile")
    try:
        session = authorize(profile, args.port)
    except Exception:
        raise SystemExit("OIDC session could not be verified") from None
    session["binding"] = profile_id(binding, profile)
    dest = session_path(args.config, args.network, args.auth_ref)
    with tempfile.NamedTemporaryFile(dir=dest.parent, mode="w", delete=False) as output:
        json.dump(session, output)
    os.replace(output.name, dest)
    print("Target sign-in completed")


if __name__ == "__main__":
    main()
