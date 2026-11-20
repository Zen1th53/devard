"""Intentionally missing CSP/HSTS headers, isolated local acceptance target only."""

import json
import secrets
import ssl
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

TOKEN = Path("/fixture/token").read_text().strip()
AUDIT = Path("/tmp/requests.jsonl")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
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
        auth = (
            self.headers.get("Authorization") == "Bearer " + TOKEN
            or self.headers.get("Cookie") == "session=" + TOKEN
        )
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
