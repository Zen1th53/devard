"""Build a pinned, runnable owned HTTP fixture for environment onboarding acceptance."""

import json
import os
import subprocess
import sys

from configure_dast import ENV, IMAGES, LIMA, ROOT, guest, podman, private_json

SERVER = """from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        body = b'{"status":"UP","fixture":"environment-onboarding"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
"""


def main():
    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    sys.path.insert(0, str(ROOT / "apps/api"))
    import django

    django.setup()
    from core.models import SourceSnapshot

    project = json.loads((ROOT / ".local/dast-state.json").read_text())["project_id"]
    snapshot = (
        SourceSnapshot.objects.filter(project_id=project, origin__kind="gitlab")
        .order_by("-created_at")
        .first()
    )
    if snapshot is None:
        raise SystemExit(
            "A real imported GitLab snapshot is required for fixture deployment identity"
        )
    deployment = {
        "commit_sha": snapshot.origin["commit_sha"],
        "repository": snapshot.origin["web_url"],
    }
    folder = ROOT / ".local/environment-fixture-build"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "server.py").write_text(SERVER)
    (folder / "Dockerfile").write_text(
        "FROM "
        + IMAGES["fixture"]
        + '\nCOPY server.py /fixture/server.py\nUSER 65534\nEXPOSE 8080\nENTRYPOINT ["python3", "/fixture/server.py"]\n'
    )
    home = guest("sh", "-c", 'printf %s "$HOME"').stdout.decode()
    destination = home + "/.local/share/appsec/environment-fixture-build"
    guest("mkdir", "-p", destination)
    for filename in ["server.py", "Dockerfile"]:
        subprocess.run(
            [str(LIMA), "copy", str(folder / filename), "appsec:" + destination + "/" + filename],
            env=ENV,
            check=True,
            stdout=subprocess.DEVNULL,
        )
    result = podman(
        "build",
        "--pull=never",
        "--network=none",
        "--label",
        "org.opencontainers.image.revision=" + deployment["commit_sha"],
        "--label",
        "org.opencontainers.image.source=" + deployment["repository"],
        "-q",
        destination,
    )
    image = result.stdout.decode().strip().splitlines()[-1]
    if not image.startswith("sha256:"):
        image = "sha256:" + image
    name = "appsec-environment-existing-fixture"
    state = {
        "application_image": image,
        "snapshot_id": str(snapshot.id),
        "deployment": {**deployment, "image_id": image},
        "deployment_is_fixture_only": True,
        "runtime_image": IMAGES["fixture"],
        "application_port": 8080,
        "health_path": "/",
        "existing_origin": "http://host.containers.internal:18088",
        "existing_fixture_container": name,
    }
    # Resolve only the built-in host gateway from a dedicated diagnostic container.
    addresses = podman(
        "run",
        "--rm",
        "--pull=never",
        "--entrypoint",
        "python3",
        IMAGES["fixture"],
        "-c",
        'import socket,json; print(json.dumps(sorted({x[4][0] for x in socket.getaddrinfo("host.containers.internal",18088,type=socket.SOCK_STREAM)})))',
    )
    # Publish only on the owned VM private host-gateway NIC, never all interfaces.
    existing = podman("inspect", name, check=False)
    if existing.returncode:
        podman(
            "run",
            "-d",
            "--name",
            name,
            "--pull=never",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--memory=128m",
            "--pids-limit=32",
            "--publish",
            json.loads(addresses.stdout)[0] + ":18088:8080",
            image,
        )
    state["allowed_cidrs"] = [
        ip + ("/128" if ":" in ip else "/32") for ip in json.loads(addresses.stdout)
    ]
    private_json(ROOT / ".local/environment-fixture-state.json", state)
    print(json.dumps(state))


if __name__ == "__main__":
    main()
