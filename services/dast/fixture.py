"""Intentionally missing CSP/HSTS headers, isolated local acceptance target only."""

import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

TOKEN = Path("/fixture/token").read_text().strip()
AUDIT = Path("/tmp/requests.jsonl")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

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
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
