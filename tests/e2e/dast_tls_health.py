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

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        ok = self.path == "/login" and data == b"username=tester&password=fixture"
        self.send_response(204 if ok else 401)
        if ok:
            self.send_header("Set-Cookie", "fixture_session=known; Secure; HttpOnly; Path=/")
        self.end_headers()

    def do_GET(self):
        valid = self.headers.get("Authorization") == "Bearer fixture"
        valid |= self.headers.get("Cookie") == "fixture_session=known"
        if self.headers.get("Cookie") == "session=expires" and self.path == "/identity":
            Handler.checks += 1
            valid = Handler.checks == 1
        if self.path == "/identity":
            self.send_response(200 if valid else 401)
            self.end_headers()
            self.wfile.write(b'{"user":"fixture"}' if valid else b'{}')
        else:
            self.send_response(200)
            self.send_header("Content-Type","text/html")
            self.end_headers()
            self.wfile.write(b"<html><head><title>Example</title></head><body>Baseline</body></html>")

server = HTTPServer(("0.0.0.0", 8443), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/certs/target.crt", "/certs/target.key")
server.socket = ctx.wrap_socket(server.socket, server_side=True)
server.serve_forever()
"""
        context = directory / "source"
        context.mkdir()
        (context / "app.py").write_text(app)
        (context / "Containerfile").write_text(
            "FROM " + IMAGES["fixture"] + "\nCOPY app.py /fixture.py\n"
            'ENTRYPOINT ["python3", "/fixture.py"]\n'
        )
        git = [
            "podman",
            "run",
            "--rm",
            "--pull=never",
            "--network=none",
            "--entrypoint",
            "git",
            "-v",
            str(context) + ":/repo:Z",
            "-w",
            "/repo",
            "docker.io/semgrep/semgrep@sha256:b68f9b68483955b85042dac7b4533757779625a02dcf91e470da4c2df1b430be",
            "-c",
            "safe.directory=/repo",
        ]
        run(*git, "init")
        run(*git, "add", "app.py", "Containerfile")
        run(
            *git,
            "-c",
            "user.name=ASOC fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-m",
            "HTTPS test application",
        )
        commit = run(*git, "rev-parse", "HEAD").decode().strip()
        repository = "https://gitlab.example/fixtures/https"
        tag = "localhost/asoc-deployment-test:" + suffix
        run(
            "podman",
            "build",
            "--pull=never",
            "--network=none",
            "--label",
            "org.opencontainers.image.revision=" + commit,
            "--label",
            "org.opencontainers.image.source=" + repository,
            "-t",
            tag,
            str(context),
        )
        image = json.loads(run("podman", "image", "inspect", tag))[0]["Id"].removeprefix("sha256:")
        dep = {"repository": repository, "commit_sha": commit, "image_id": "sha256:" + image}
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
                tag,
            )
            lease = {
                "run_id": str(uuid.uuid4()),
                "network": network,
                "target_container": target,
                "scanner": "zap",
                "profile": {**profile, "deployment": dep},
                "origin": "https://appsec-target:8443",
                "tls_ca_pem": trusted,
            }
            result = runtime.scan(lease)
            assert result["status"] == "completed" and result["health"]["status_code"] == 200
            assert not result["results"]
            assert result["health"]["deployment"]["commit_sha"] == commit
            try:
                runtime.observe_deployment(
                    {**lease, "profile": {"deployment": {**dep, "commit_sha": "f" * 40}}}
                )
            except runtime.BoundaryError:
                pass
            else:
                raise AssertionError("Incorrect image revision accepted")
            auth = {
                "type": "bearer",
                "value": "fixture",
                "verify_path": "/identity",
                "identity_field": "user",
                "expected": "fixture",
            }
            verified = runtime.scan({**lease, "auth": auth, "run_id": str(uuid.uuid4())})
            assert verified["health"]["auth_verified"] is True
            baseline = runtime.scan(
                {**lease, "profile": {**profile, "mode": "baseline"}, "run_id": str(uuid.uuid4())}
            )
            assert baseline["status"] == "completed" and baseline["results"], baseline
            assert all(row["endpoint"] == lease["origin"] + "/" for row in baseline["results"])
            order = ["/ready", "/", "/ready"]
            scenario = runtime.scan(
                {
                    **lease,
                    "profile": {**profile, "mode": "scenario"},
                    "openapi": {
                        "paths": {p: {"get": {}} for p in order},
                        "x-asoc-get-sequence": order,
                    },
                    "auth": {
                        **auth,
                        "type": "form",
                        "username": "tester",
                        "login_path": "/login",
                        "cookie_name": "fixture_session",
                    },
                }
            )
            assert scenario["health"]["auth_verified"] and scenario["health"]["scenario"] == [
                {"path": p, "status": 200} for p in order
            ]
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
                        "deployed_commit": commit,
                        "incorrect_revision_denied": True,
                        "form_authenticated_scenario": scenario["health"]["scenario"],
                        "passive_https_findings": len(baseline["results"]),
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
            run("podman", "rmi", tag)


if __name__ == "__main__":
    main()
