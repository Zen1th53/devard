import json
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from services.runner.__main__ import API, credentials

TOKEN = "asoc_runner_" + "a" * 43
IDENTITY = {"id": "00000000-0000-4000-8000-000000000001", "token": TOKEN, "scanners": ["semgrep"]}


def test_registered_manifest_is_required_without_legacy_and_rejects_malformed_values(monkeypatch):
    monkeypatch.delenv("APPSEC_RUNNER_TOKEN", raising=False)
    monkeypatch.delenv("APPSEC_RUNNER_IDENTITIES_JSON", raising=False)
    with pytest.raises(SystemExit, match="Enroll"):
        credentials({"semgrep": {}})
    for value in [
        [],
        {},
        [dict(IDENTITY, token="asoc_runner_" + "\n" * 43)],
        [dict(IDENTITY, id="bad")],
        [dict(IDENTITY, scanners=["grype"])],
        [dict(IDENTITY, secret="extra")],
    ]:
        monkeypatch.setenv("APPSEC_RUNNER_IDENTITIES_JSON", json.dumps(value))
        with pytest.raises(SystemExit, match="Invalid runner identity configuration"):
            credentials({"semgrep": {}})
    monkeypatch.setenv("APPSEC_RUNNER_IDENTITIES_JSON", json.dumps([IDENTITY]))
    assert credentials({"semgrep": {}}) == [IDENTITY]


def test_worker_http_never_redirects_credential_or_uses_proxy(monkeypatch):
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            seen.append((self.path, self.headers.get("Authorization")))
            if self.path.endswith("/redirect"):
                self.send_response(302)
                self.send_header("Location", "/credential-sink")
                self.end_headers()
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
        client = API("http://127.0.0.1:" + str(server.server_port), TOKEN)
        with pytest.raises(urllib.error.HTTPError) as denied:
            client.request("redirect")
        assert denied.value.code == 302
        assert seen == [("/api/v1/internal/runner/redirect", "Bearer " + TOKEN)]
        with client.request("safe") as response:
            assert response.status == 200
        assert len(seen) == 2 and not any(path == "/credential-sink" for path, _ in seen)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
