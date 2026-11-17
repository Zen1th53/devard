import argparse
import fcntl
import hashlib
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from .runtime import Runtime, preflight


class API:
    def __init__(self, base, token, attempt=None):
        self.base = base.rstrip("/") + "/api/v1/internal/runner/"
        self.token, self.attempt = token, attempt

    def request(self, suffix, data=None, content_type="application/json", method=None):
        url = self.base + (f"attempts/{self.attempt}/" if self.attempt else "") + suffix
        if isinstance(data, dict):
            data = json.dumps(data).encode()
        return urllib.request.urlopen(
            urllib.request.Request(
                url,
                data=data,
                headers={"Authorization": "Bearer " + self.token, "Content-Type": content_type},
                method=method,
            ),
            timeout=20,
        )

    def call(self, suffix, payload):
        with self.request(suffix, payload) as response:
            content = response.read()
            return json.loads(content) if content else None

    def download(self, suffix, destination, limit):
        with self.request(suffix) as response, destination.open("xb") as output:
            size = 0
            while chunk := response.read(65536):
                size += len(chunk)
                if size > limit:
                    raise RuntimeError("Download size limit")
                output.write(chunk)

    def report(self, data):
        with self.request("report", data, "application/octet-stream", "PUT") as response:
            return json.load(response)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--api", required=True)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--runner-id", default="local-linux-runner")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    url = urllib.parse.urlparse(args.api)
    if url.scheme != "https" and not (
        url.scheme == "http" and url.hostname in ("localhost", "127.0.0.1")
    ):
        raise SystemExit("Use HTTPS for remote control plane")
    profile = json.loads(args.profile.read_text())
    profiles = {"semgrep": profile, **profile.get("additional_scanners", {})}
    if set(profiles) - {"semgrep", "gitleaks", "syft", "grype"}:
        raise SystemExit("Unsupported scanner allowlist")
    for allowed in profiles.values():
        preflight(allowed)
    args.workspace.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (args.workspace / ".runner.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        owner = hashlib.sha256(args.runner_id.encode()).hexdigest()[:20]
        runtime = Runtime(args.workspace / "jobs", owner)
        runtime.reap(startup=True)
        api = API(args.api, os.environ["APPSEC_RUNNER_TOKEN"])
        while True:
            runtime.reap()
            job = api.call("lease", {"runner_id": args.runner_id, "scanners": list(profiles)})
            if job:
                attempt_api = API(args.api, job["capability"], job["attempt_id"])
                if any(
                    job["profile"].get(k) != profiles.get(job.get("scanner", "semgrep"), {}).get(k)
                    for k in ("image", "rules_sha256", "scanner_version", "platform")
                ):
                    attempt_api.call("finalize", {"outcome": "failed", "exit_code": None})
                    raise RuntimeError("Job profile differs from runner allowlist")
                if job.get("scanner") == "grype":
                    allowed = profiles["grype"]
                    if any(
                        job["profile"].get(k) != allowed.get(k)
                        for k in ("database_sha256", "database_built_at", "database_schema")
                    ):
                        attempt_api.call("finalize", {"outcome": "failed", "exit_code": None})
                        raise RuntimeError("Database differs from runner allowlist")
                    job["database_path"] = allowed["database_path"]
                try:
                    outcome = runtime.execute(job, attempt_api)
                except Exception:
                    # Never log raw exceptions: transport/scanner messages can contain source/secrets.
                    outcome = {"outcome": "failed", "exit_code": None}
                    print(
                        "Attempt execution failed; structured diagnostic: runner_error", flush=True
                    )
                try:
                    attempt_api.call("finalize", outcome)
                except urllib.error.HTTPError as exc:
                    if exc.code != 409:
                        raise RuntimeError("Finalize transport failed") from None
            if args.once:
                return
            time.sleep(3)


if __name__ == "__main__":
    main()
