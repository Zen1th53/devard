"""Dedicated Linux DAST worker; registered project identity, fixed approved profiles."""

import argparse
import json
import os
import stat
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from .runtime import scan


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class API:
    def __init__(self, base):
        parsed = urlsplit(base)
        if parsed.scheme != "https" and not (
            parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "::1"}
        ):
            raise ValueError("HTTPS API or explicit loopback tunnel required")
        if (
            parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.path not in {"", "/"}
        ):
            raise ValueError("Invalid API origin")
        self.base = base.rstrip("/") + "/api/v1/internal/dast/"
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def call(self, path, data, token):
        request = urllib.request.Request(
            self.base + path,
            data=json.dumps(data).encode(),
            method="POST",
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + token},
        )
        with self.opener.open(request, timeout=15) as response:
            if response.status == 204:
                return None
            raw = response.read(2 * 1024 * 1024 + 1)
            if len(raw) > 2 * 1024 * 1024:
                raise ValueError("Oversized API response")
            return json.loads(raw)


def identity(path):
    info = path.stat()
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077 or info.st_size > 8192:
        raise ValueError("Private identity file required")
    data = json.loads(path.read_text())
    if (
        not isinstance(data, dict)
        or not isinstance(data.get("token"), str)
        or not data["token"].startswith("asoc_runner_")
        or not isinstance(data.get("scanners"), list)
        or not set(data["scanners"]) <= {"nuclei", "zap"}
    ):
        raise ValueError("Invalid DAST identity")
    return data


def process(api, principal):
    lease = api.call("lease", {"scanners": principal["scanners"]}, principal["token"])
    if lease is None:
        return False
    run = lease["run_id"]
    token = lease["capability"]

    def check():
        result = api.call("runs/" + run + "/state", {}, token)
        if result["status"] != "running":
            raise RuntimeError("Scan no longer active")

    try:
        check()
        result = scan(lease, check)
        check()
        api.call("runs/" + run + "/complete", result, token)
        print("DAST " + run + " " + result["status"], flush=True)
    except (OSError, ValueError, RuntimeError, urllib.error.HTTPError) as exc:
        # No URL, authorization value, raw request, command output or report logging.
        try:
            api.call(
                "runs/" + run + "/complete",
                {
                    "status": "failed",
                    "diagnostic_code": "runtime_" + type(exc).__name__.lower(),
                    "results": [],
                },
                token,
            )
        except Exception:
            pass
        print("DAST " + run + " interrupted: " + type(exc).__name__, flush=True)
    return True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--api", required=True)
    parser.add_argument("--identity", type=Path, required=True)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    api = API(args.api)
    while True:
        try:
            worked = process(api, identity(args.identity))
        except (OSError, ValueError, urllib.error.HTTPError):
            worked = False
        if args.once:
            return
        time.sleep(1 if worked else 3)


if __name__ == "__main__":
    main()
