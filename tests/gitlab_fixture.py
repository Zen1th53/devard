"""Local GitLab protocol fixture + real git-http-backend; not a GitLab acceptance stand."""

import base64
import json
import os
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from urllib.parse import unquote, urlsplit

import pytest


def git(path, *args):
    return (
        subprocess.run(
            ["git", *args], cwd=path, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        .stdout.decode()
        .strip()
    )


@pytest.fixture
def gitlab_server(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    git(source, "init", "-b", "main")
    git(source, "config", "user.email", "fixture@example.invalid")
    git(source, "config", "user.name", "Fixture")
    package = {"name": "appsec-gitlab-protocol-fixture", "version": "1.0.0"}
    (source / "package.json").write_text(json.dumps(package))
    (source / "package-lock.json").write_text(
        json.dumps({**package, "lockfileVersion": 3, "packages": {"": package}})
    )
    (source / "demo.py").write_text("eval(value)\n")
    (source / "hidden.txt").write_text("must remain in snapshot\n")
    (source / ".gitattributes").write_text("hidden.txt export-ignore\n")
    git(source, "add", ".")
    git(source, "commit", "-m", "first")
    first = git(source, "rev-parse", "HEAD")
    repos = tmp_path / "http"
    (repos / "org").mkdir(parents=True)
    bare = repos / "org/repo.git"
    git(repos, "clone", "--bare", str(source), str(bare))
    git(bare, "config", "uploadpack.allowReachableSHA1InWant", "true")
    token = "fixture-private-token"
    state = SimpleNamespace(
        source=source,
        bare=bare,
        sha=first,
        first=first,
        token=token,
        requests=[],
        move_on_resolve=False,
        protected=True,
        pipeline={
            "id": 101,
            "project_id": 7,
            "sha": first,
            "ref": "main",
            "source": "push",
            "tag": False,
        },
    )

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            self.handle_request()

        def do_POST(self):
            self.handle_request()

        def handle_request(self):
            url = urlsplit(self.path)
            state.requests.append(url.path)
            if url.path.startswith("/api/"):
                if self.headers.get("PRIVATE-TOKEN") != token:
                    self.send_error(401)
                    return
                if url.path == "/api/v4/projects/7":
                    data = {"id": 7, "path_with_namespace": "org/repo", "default_branch": "main"}
                    if hasattr(state, "visibility"):
                        data["visibility"] = state.visibility
                elif url.path == "/api/v4/projects/7/languages":
                    data = {"Python": 100.0}
                elif unquote(url.path) == "/api/v4/projects/7/repository/branches/main":
                    data = {
                        "name": "main",
                        "protected": state.protected,
                        "commit": {"id": state.sha},
                    }
                elif url.path == "/api/v4/projects/7/pipelines/101":
                    data = state.pipeline
                else:
                    self.send_error(404)
                    return
                output = json.dumps(data).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(output)))
                self.end_headers()
                self.wfile.write(output)
                return
            if (
                self.headers.get("Authorization")
                != "Basic " + base64.b64encode(("oauth2:" + token).encode()).decode()
            ):
                self.send_error(401)
                return
            env = {
                **os.environ,
                "GIT_PROJECT_ROOT": str(repos),
                "GIT_HTTP_EXPORT_ALL": "1",
                "PATH_INFO": url.path,
                "REQUEST_METHOD": self.command,
                "QUERY_STRING": url.query,
                "CONTENT_TYPE": self.headers.get("Content-Type", ""),
                "CONTENT_LENGTH": self.headers.get("Content-Length", "0"),
                "REMOTE_USER": "fixture",
            }
            body = self.rfile.read(int(env["CONTENT_LENGTH"]))
            result = subprocess.run(
                ["git", "http-backend"],
                env=env,
                input=body,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=10,
            )
            header, payload = result.stdout.split(b"\r\n\r\n", 1)
            headers = [line.decode().split(":", 1) for line in header.split(b"\r\n")]
            status = next(
                (int(v.strip().split()[0]) for k, v in headers if k.lower() == "status"), 200
            )
            self.send_response(status)
            for key, value in headers:
                if key.lower() != "status":
                    self.send_header(key, value.strip())
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    state.url = "http://127.0.0.1:" + str(server.server_port)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield state
    server.shutdown()
    server.server_close()
    thread.join(timeout=3)
