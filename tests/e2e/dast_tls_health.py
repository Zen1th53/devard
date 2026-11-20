"""Run in the local Linux VM against an ephemeral, isolated TLS fixture."""

import hashlib
import json
import subprocess
import tempfile
import uuid
from pathlib import Path

from infra.dev.configure_dast import IMAGES
from services.dast import runtime


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, timeout=40).stdout


def certificate(directory, name, dns):
    key = directory / (name + ".key")
    cert = directory / (name + ".crt")
    run(
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=" + dns,
        "-addext",
        "subjectAltName=DNS:" + dns,
        "-keyout",
        key,
        "-out",
        cert,
    )
    return cert.read_text()


def main():
    suffix = uuid.uuid4().hex
    network = "appsec-dast-tls-" + suffix
    target = "appsec-dast-target-" + suffix
    profile = {
        "mode": "healthcheck",
        "max_rps": 5,
        "platform": "linux/arm64",
        "image": IMAGES["zap"],
        "license_reviewed": True,
        "rules_sha256": hashlib.sha256(
            Path("scanners/adapters/zap/baseline.json").read_bytes()
        ).hexdigest(),
    }
    with tempfile.TemporaryDirectory() as work:
        directory = Path(work)
        trusted = certificate(directory, "target", "appsec-target")
        other = certificate(directory, "other", "other")
        app = """
from http.server import BaseHTTPRequestHandler, HTTPServer
import ssl

class Handler(BaseHTTPRequestHandler):
    checks = 0

    def do_GET(self):
        valid = self.headers.get("Authorization") == "Bearer fixture"
        if self.headers.get("Cookie") == "session=expires" and self.path == "/identity":
            Handler.checks += 1
            valid = Handler.checks == 1
        if self.path == "/identity":
            self.send_response(200 if valid else 401)
            self.end_headers()
            self.wfile.write(b'{"user":"fixture"}' if valid else b'{}')
        else:
            self.send_response(200)
            self.end_headers()

server = HTTPServer(("0.0.0.0", 8443), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/certs/target.crt", "/certs/target.key")
server.socket = ctx.wrap_socket(server.socket, server_side=True)
server.serve_forever()
"""
        run("podman", "network", "create", "--internal", network)
        try:
            run(
                "podman",
                "run",
                "-d",
                "--pull=never",
                "--network",
                network,
                "--network-alias",
                "appsec-target",
                "--name",
                target,
                "--read-only",
                "--cap-drop=ALL",
                "-v",
                work + ":/certs:ro,Z",
                "--workdir",
                "/tmp",
                "--entrypoint",
                "python3",
                IMAGES["fixture"],
                "-c",
                app,
            )
            lease = {
                "run_id": str(uuid.uuid4()),
                "network": network,
                "target_container": target,
                "scanner": "zap",
                "profile": profile,
                "origin": "https://appsec-target:8443",
                "tls_ca_pem": trusted,
            }
            result = runtime.scan(lease)
            assert result["status"] == "completed" and result["health"]["status_code"] == 200
            assert not result["results"]
            auth = {
                "type": "bearer",
                "value": "fixture",
                "verify_path": "/identity",
                "identity_field": "user",
                "expected": "fixture",
            }
            verified = runtime.scan({**lease, "auth": auth, "run_id": str(uuid.uuid4())})
            assert verified["health"]["auth_verified"] is True
            for invalid in [
                {"tls_ca_pem": other},
                {"auth": {**auth, "type": "cookie", "value": "session=expires"}},
            ]:
                try:
                    runtime.scan({**lease, **invalid, "run_id": str(uuid.uuid4())})
                except runtime.BoundaryError as error:
                    assert str(error) == "scanner_failed"
                else:
                    raise AssertionError("Invalid TLS or expired session accepted")
            print(
                json.dumps(
                    {
                        "trusted_https": 200,
                        "untrusted_ca_rejected": True,
                        "verified_identity": True,
                        "expiry_during_healthcheck_denied": True,
                    }
                )
            )
        finally:
            subprocess.run(
                ["podman", "rm", "--force", "--ignore", target], check=True, capture_output=True
            )
            run("podman", "network", "rm", network)


if __name__ == "__main__":
    main()
