"""Owned HTTPS endpoint for verifying gateway SNI and private CA enforcement."""

import json
import subprocess

from configure_dast import ENV, LIMA, ROOT, guest, podman, private_json


def main():
    state_path = ROOT / ".local/environment-fixture-state.json"
    state = json.loads(state_path.read_text())
    folder = ROOT / ".local/environment-fixture-tls"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    key, cert = folder / "server.key", folder / "server.crt"
    if not cert.exists():
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "7",
                "-keyout",
                str(key),
                "-out",
                str(cert),
                "-subj",
                "/CN=host.containers.internal",
                "-addext",
                "subjectAltName=DNS:host.containers.internal",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        key.chmod(0o600)
    (folder / "server.py").write_text("""import ssl, json
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        body = b'{"status":"UP","fixture":"gateway-tls"}'
        if self.path == "/deployment":
            data = json.loads(Path("/fixture/deployment.json").read_text())
            data["challenge"] = self.headers.get("X-ASOC-Deployment-Challenge", "")
            body = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)
server = ThreadingHTTPServer(("0.0.0.0",8443), Handler)
context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("/fixture/server.crt","/fixture/server.key")
server.socket=context.wrap_socket(server.socket,server_side=True)
server.serve_forever()
""")
    image = json.loads(podman("image", "inspect", state["runtime_image"]).stdout)[0]
    manifest = {
        "repository": state["deployment"]["repository"],
        "commit_sha": state["deployment"]["commit_sha"],
        "image_id": "sha256:" + image["Id"].removeprefix("sha256:"),
        "deployment_id": "owned-environment-tls-fixture",
    }
    (folder / "deployment.json").write_text(json.dumps(manifest))
    home = guest("sh", "-c", 'printf %s "$HOME"').stdout.decode()
    destination = home + "/.local/share/appsec/environment-tls-fixture"
    guest("mkdir", "-p", destination)
    guest("chmod", "700", destination)
    for name in ["server.py", "server.crt", "server.key", "deployment.json"]:
        subprocess.run(
            [str(LIMA), "copy", str(folder / name), "appsec:" + destination + "/" + name],
            env=ENV,
            check=True,
            stdout=subprocess.DEVNULL,
        )
    guest("chmod", "600", destination + "/server.key")
    name = "appsec-environment-existing-tls-fixture"
    if podman("inspect", name, check=False).returncode:
        host = state["allowed_cidrs"][0].split("/")[0]
        podman(
            "run",
            "-d",
            "--name",
            name,
            "--pull=never",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--memory=128m",
            "--pids-limit=32",
            "--publish",
            host + ":18089:8443",
            "--volume",
            destination + ":/fixture:ro,Z",
            "--entrypoint",
            "python3",
            state["runtime_image"],
            "/fixture/server.py",
        )
    state.update(
        deployment_probe={
            "path": "/deployment",
            "repository": manifest["repository"],
            "expected_deployment_id": manifest["deployment_id"],
            "repository_field": "repository",
            "commit_field": "commit_sha",
            "image_field": "image_id",
            "deployment_id_field": "deployment_id",
            "challenge_field": "challenge",
            "max_age_seconds": 900,
        },
        external_deployment_manifest=manifest,
        existing_tls_origin="https://host.containers.internal:18089",
        tls_ca_pem=cert.read_text(),
        existing_tls_fixture_container=name,
    )
    private_json(state_path, state)
    print(
        "Owned HTTPS fixture ready; TLS CA and origin saved to .local/environment-fixture-state.json"
    )


if __name__ == "__main__":
    main()
