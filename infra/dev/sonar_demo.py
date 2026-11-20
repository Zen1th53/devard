"""Configure and serve the developer-only Sonar fixture for a local GitLab acceptance run."""

import argparse
import base64
import json
import os
import secrets
import shutil
import signal
import ssl
import subprocess
import sys
import time
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

root = Path(__file__).resolve().parents[2]
work = root / ".local/sonar-demo"
binding = root / ".local/sonar.json"
os.umask(0o077)
target = "appsec-sonar-demo"
docker = ["docker"]
port = 18443
server_image = "sonarqube@sha256:65541accbdb92e27fe770fc6ba99988a3dd5a0c71ffafd67f88abfad366996fa"
scanner_image = "sonarsource/sonar-scanner-cli@sha256:6e6eca4d552695a98fb7dab84f0c1bd0885ebbfe272654d1552e24bd7f452d51"


def docker_id(*args):
    return subprocess.check_output([*docker, *args], text=True).strip()


def sonar(path, auth=None, form=None):
    cfg = [
        "silent",
        "show-error",
        "fail-with-body",
        "max-time = 15",
        "url = " + json.dumps("http://127.0.0.1:9000" + path),
    ]
    if auth:
        cfg += ["header = " + json.dumps("Authorization: " + auth)]
    if form:
        cfg += ['request = "POST"', "data = " + json.dumps(urlencode(form))]
    result = subprocess.run(
        [*docker, "exec", "-i", target, "curl", "--config", "-"],
        input="\n".join(cfg),
        text=True,
        capture_output=True,
    )
    if result.returncode:
        raise RuntimeError("Sonar refused the configured request")
    return json.loads(result.stdout) if result.stdout else {}


def basic(user, pw):
    return "Basic " + base64.b64encode((user + ":" + pw).encode()).decode()


def private(p, v):
    with os.fdopen(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        json.dump(v, f)


def initialize(run_id, undo):
    import django

    os.environ.update(json.loads((root / ".local/dev-env.json").read_text()))
    os.environ["DJANGO_SETTINGS_MODULE"] = "config.settings"
    sys.path[:0] = [str(root / "apps/api"), str(root)]
    django.setup()
    from core.models import ScanRun
    from core.runner_identities import Revoke, Runners
    from django.contrib.auth import get_user_model
    from rest_framework.test import APIRequestFactory, force_authenticate

    if binding.exists() or work.exists():
        raise SystemExit(
            "A Sonar configuration exists. Use the operator runbook to extend its project bindings."
        )
    run = ScanRun.objects.get(id=run_id)
    source = run.snapshot.origin

    if (
        not source.get("repository_path", "").startswith("root/appsec-acceptance-")
        or source.get("ref") != "main"
    ):
        raise ValueError("Select the local acceptance GitLab project on main")
    work.mkdir(mode=0o700)
    undo.callback(shutil.rmtree, work)
    network_id = docker_id("network", "create", "--internal", target)
    undo.callback(docker_id, "network", "rm", network_id)
    server_id = docker_id(
        "run",
        "-d",
        "--name",
        target,
        "--network",
        target,
        "--restart",
        "unless-stopped",
        "-e",
        "SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true",
        server_image,
    )
    undo.callback(docker_id, "rm", "-fv", server_id)
    for _ in range(100):
        try:
            if sonar("/api/system/status").get("status") == "UP":
                break
        except RuntimeError:
            pass
        time.sleep(2)
    else:
        raise RuntimeError("SonarQube did not become available")
    print("upstream ready", sonar("/api/system/status")["status"], flush=True)
    pw = secrets.token_urlsafe(32) + "!aA9"
    sonar(
        "/api/users/change_password",
        basic("admin", "admin"),
        {"login": "admin", "previousPassword": "admin", "password": pw},
    )
    private(work / "admin.json", {"login": "admin", "password": pw})
    auth = basic("admin", pw)
    key = "asoc-direct-" + secrets.token_hex(4)
    sonar(
        "/api/projects/create",
        auth,
        {
            "name": "ASOC direct fixture",
            "project": key,
            "visibility": "public",
            "mainBranch": "main",
        },
    )
    token = sonar(
        "/api/user_tokens/generate",
        auth,
        {"name": key, "projectKey": key, "type": "PROJECT_ANALYSIS_TOKEN"},
    )["token"]
    reader = "readonly-" + secrets.token_hex(4)
    rp = secrets.token_urlsafe(32) + "!aA9"
    sonar("/api/users/create", auth, {"login": reader, "name": "Fixture reader", "password": rp})
    read_token = sonar("/api/user_tokens/generate", basic(reader, rp), {"name": "read"})["token"]
    priv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "ASOC local Sonar fixture")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(priv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), critical=False
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(priv_key, hashes.SHA256())
    )
    pem = work / "ca.pem"
    priv = work / "tls-key.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    priv.write_bytes(
        priv_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    priv.chmod(0o600)
    origin = "https://127.0.0.1:" + str(port)
    image = scanner_image
    cfg = {
        "project_key": key,
        "organization_id": str(run.project.organization_id),
        "gitlab_project_id": source["remote_project_id"],
        "gitlab_instance_url": source["instance_url"],
        "gitlab_ref": source["ref"],
        "token": read_token,
        "origin": origin,
        "ca_file": str(pem),
        "submission": {"image": image, "server_ref": "sonar-demo"},
    }

    actor = get_user_model().objects.get(username="owner")

    def api(view, data, **payload):
        req = APIRequestFactory().post("/", data, format="json")
        force_authenticate(req, actor)
        return view.as_view()(req, id=run.project_id, **payload)

    runner = api(Runners, {"name": "local-sonar-demo", "scanners": ["sonar"]})
    if runner.status_code != 201:
        raise RuntimeError("Runner enrollment refused")

    undo.callback(api, Revoke, {}, runner_id=runner.data["runner"]["id"])

    worker = {
        "api": "http://127.0.0.1:8000",
        "project_id": str(run.project_id),
        "project_key": key,
        "server_ref": "sonar-demo",
        "image": image,
        "server_container_id": docker_id("inspect", "--format", "{{.Id}}", target),
        "network_id": docker_id("network", "inspect", "--format", "{{.Id}}", target),
        "analysis_token": token,
        "runner_token": runner.data["token"],
        "report_origin": origin,
    }
    private(work / "worker.json", worker)
    private(binding, {"projects": {str(run.project_id): cfg}})
    undo.pop_all()
    print("SonarQube configured for project", run.project_id, flush=True)


def serve():
    worker = json.loads((work / "worker.json").read_text())
    if docker_id("inspect", "--format", "{{.Id}}", target) != worker["server_container_id"]:
        raise RuntimeError("Sonar server identity changed")
    read_token = json.loads(binding.read_text())["projects"][worker["project_id"]]["token"]

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            h = self.headers.get("Authorization", "")
            if not secrets.compare_digest(h.encode(), "Bearer ".encode() + read_token.encode()):
                self.send_error(403)
                return
            if urlsplit(self.path).path not in [
                "/api/ce/task",
                "/api/project_analyses/search",
                "/api/qualitygates/project_status",
            ]:
                self.send_error(404)
                return
            try:
                data = sonar(self.path, h)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(data).encode())
            except Exception:
                self.send_error(502)

        def log_message(self, *a):
            pass

    with ThreadingHTTPServer(("127.0.0.1", port), Handler) as gateway:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(work / "ca.pem", work / "tls-key.pem")
        gateway.socket = tls.wrap_socket(gateway.socket, server_side=True)
        runner = subprocess.Popen(
            [sys.executable, "-m", "services.sonar", "--config", str(work / "worker.json")],
            cwd=root,
        )

        def stop(*args):
            raise SystemExit(0)

        signal.signal(signal.SIGTERM, stop)
        try:
            gateway.serve_forever()
        finally:
            runner.terminate()
            runner.wait(timeout=15)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init").add_argument("--run", required=True)
    sub.add_parser("serve")
    args = parser.parse_args()

    if args.command == "init":
        with ExitStack() as undo:
            initialize(args.run, undo)
    else:
        serve()
