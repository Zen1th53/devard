"""Intentionally missing CSP/HSTS headers, isolated local acceptance target only."""

import json
import secrets
import ssl
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

TOKEN = Path("/fixture/token").read_text().strip()
AUDIT = Path("/tmp/requests.jsonl")
ORDERS = {}
CHALLENGES = {}
API_TOKENS = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def authenticated(self):
        bearer = self.headers.get("Authorization", "").removeprefix("Bearer ")
        cookie = self.headers.get("Cookie", "").removeprefix("session=")
        return any(
            value == TOKEN or API_TOKENS.get(value, 0) > time.monotonic()
            for value in (bearer, cookie)
        )

    def api_auth(self):
        if self.path not in {"/api/challenge", "/api/login"}:
            return False
        if not isinstance(self.connection, ssl.SSLSocket):
            self.send_error(400)
            return True
        with AUDIT.open("a") as log:
            log.write(
                json.dumps(
                    {
                        "time": time.monotonic(),
                        "path": self.path,
                        "method": self.command,
                        "authenticated": False,
                    }
                )
                + "\n"
            )
        if self.path == "/api/challenge" and self.command == "GET":
            nonce = secrets.token_urlsafe(24)
            CHALLENGES[nonce] = time.monotonic() + 60
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"nonce": nonce}).encode())
            return True
        if self.path != "/api/login" or self.command != "POST":
            self.send_error(405)
            return True
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 < length <= 8192:
            self.send_error(400)
            return True
        try:
            body = json.loads(self.rfile.read(length))
            valid = (
                isinstance(body, dict)
                and body.get("username") == "dast-user"
                and isinstance(body.get("password"), str)
                and secrets.compare_digest(body["password"], TOKEN)
                and CHALLENGES.pop(body.get("nonce", ""), 0) > time.monotonic()
            )
        except (ValueError, TypeError):
            valid = False
        token = secrets.token_urlsafe(32) if valid else None
        if token:
            API_TOKENS[token] = time.monotonic() + 600
        self.send_response(200 if valid else 401)
        self.send_header("Content-Type", "application/json")
        if token:
            self.send_header(
                "Set-Cookie", "session=" + token + "; Path=/; Secure; HttpOnly; SameSite=Lax"
            )
        self.end_headers()
        self.wfile.write(
            json.dumps(
                {"access_token": token, "expires_in": 600}
                if valid
                else {"error": "invalid_credentials"}
            ).encode()
        )
        return True

    def orders(self):
        path = urlsplit(self.path).path
        if path != "/orders" and not path.startswith("/orders/"):
            return False
        auth = self.authenticated()
        with AUDIT.open("a") as log:
            log.write(
                json.dumps(
                    {
                        "time": time.monotonic(),
                        "path": path,
                        "method": self.command,
                        "authenticated": auth,
                    }
                )
                + "\n"
            )
        status, result = 401, {"error": "unauthenticated"}
        key = path.removeprefix("/orders/")
        revision = ""
        if auth:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 <= size <= 65536:
                self.send_error(413)
                return True
            try:
                payload = json.loads(self.rfile.read(size)) if size else {}
            except ValueError:
                payload = {}
            if self.command == "POST" and path == "/orders":
                key = secrets.token_hex(10)
                result = {"id": key, "name": payload.get("name"), "revision": secrets.token_hex(8)}
                ORDERS[key] = result
                status = 201
            elif key not in ORDERS:
                status, result = 404, {"error": "not_found"}
            elif self.command == "DELETE":
                ORDERS.pop(key)
                status, result = 204, None
            elif self.command == "PUT":
                ORDERS[key]["name"] = payload.get("name")
                status, result = 200, ORDERS[key]
            elif self.command == "GET":
                status, result = 200, ORDERS[key]
                supplied = self.headers.get("X-Revision")
                query = parse_qs(urlsplit(self.path).query).get("revision", [None])[0]
                if (supplied and supplied != result["revision"]) or (
                    query and query != result["revision"]
                ):
                    status, result = 409, {"error": "revision_mismatch"}
            else:
                status, result = 405, {"error": "method_not_allowed"}
            if isinstance(result, dict):
                revision = result.get("revision", "")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        if revision:
            self.send_header("X-Revision", revision)
        self.end_headers()
        if result is not None:
            self.wfile.write(json.dumps(result).encode())
        return True

    def workflow(self):
        auth = self.authenticated()
        with AUDIT.open("a") as log:
            log.write(
                json.dumps(
                    {
                        "time": time.monotonic(),
                        "path": self.path,
                        "method": self.command,
                        "authenticated": auth,
                    }
                )
                + "\n"
            )
        length = int(self.headers.get("Content-Length", "0"))
        if length > 65536:
            self.send_error(413)
            return
        data = self.rfile.read(length)
        self.send_response(200 if auth else 401)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(
            json.dumps({"ok": auth, "received_bytes": len(data), "method": self.command}).encode()
        )

    def do_PUT(self):
        if self.orders():
            return
        if self.path == "/workflow":
            return self.workflow()
        self.send_error(404)

    do_PATCH = do_PUT
    do_DELETE = do_PUT

    def do_POST(self):
        if self.api_auth():
            return
        if self.orders():
            return
        if self.path == "/workflow":
            return self.workflow()
        if self.path != "/login" or not isinstance(self.connection, ssl.SSLSocket):
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 < length < 8192:
            self.send_error(400)
            return
        data = parse_qs(self.rfile.read(length).decode("ascii"))
        valid = data.get("username") == ["dast-user"] and secrets.compare_digest(
            data.get("password", [""])[0], TOKEN
        )
        self.send_response(204 if valid else 401)
        if valid:
            self.send_header("Set-Cookie", "session=" + TOKEN + "; Path=/; Secure; HttpOnly")
        self.end_headers()

    def do_GET(self):
        if self.api_auth():
            return
        if self.orders():
            return
        auth = self.authenticated()
        with AUDIT.open("a") as log:
            log.write(
                json.dumps(
                    {
                        "time": time.monotonic(),
                        "path": self.path,
                        "method": "GET",
                        "authenticated": auth,
                    }
                )
                + "\n"
            )
        if self.path in {"/api/me", "/private"}:
            if not auth:
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":"unauthenticated"}')
                return
            body = json.dumps({"user": "dast-user", "ok": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path != "/":
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(
            b"<!doctype html><html><head><title>AppSec isolated acceptance</title></head><body><h1>Intentional missing CSP header</h1></body></html>"
        )


if __name__ == "__main__":
    tls = Path("/fixture/tls.crt").exists()
    server = ThreadingHTTPServer(("0.0.0.0", 8443 if tls else 8080), Handler)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain("/fixture/tls.crt", "/fixture/tls.key")
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
