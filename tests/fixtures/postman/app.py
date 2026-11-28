"""Owned endpoint asserting the exact bytes and script-derived query value."""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, body):
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.reply(200, {"id": 42})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        query = parse_qs(urlsplit(self.path).query)
        ok = raw == b"\x00\xff" and query.get("id") == ["42"]
        self.reply(200 if ok else 422, {"accepted": ok, "bytes": len(raw)})


HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
