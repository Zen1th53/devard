"""Exchange a UI-issued one-time enrollment token for a private runner identity."""

import argparse
import getpass
import json
import os
import sys
import urllib.parse
import urllib.request
from pathlib import Path

from .__main__ import NoRedirect


def register(api, token, destination):
    url = urllib.parse.urlsplit(api)
    if (
        url.scheme != "https"
        or not url.hostname
        or url.username
        or url.password
        or url.path not in {"", "/"}
        or url.query
        or url.fragment
    ):
        raise ValueError("Use the HTTPS origin of Devard")
    destination = Path(destination)
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Reserve the destination before consuming the one-use token. Never overwrite
    # an enrolled identity (even on a repeated register command).
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        request = urllib.request.Request(
            api.rstrip("/") + "/api/v1/runner-enrollment/exchange",
            data=b"{}",
            headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
        )
        with opener.open(request, timeout=30) as response:
            result = json.load(response)
        runner = result["runner"]
        identity = {
            "id": str(runner["id"]),
            "token": result["token"],
            "scanners": runner["scanners"],
        }
        data = {"APPSEC_RUNNER_IDENTITIES_JSON": json.dumps([identity])}
        with os.fdopen(fd, "w") as output:
            fd = None
            json.dump(data, output)
            output.flush()
            os.fsync(output.fileno())
        return runner["name"]
    except BaseException:
        if fd is not None:
            os.close(fd)
        destination.unlink(missing_ok=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", required=True)
    parser.add_argument(
        "--output", type=Path, default=Path.home() / ".config/devard/identities.json"
    )
    parser.add_argument(
        "--token-stdin", action="store_true", help="Read enrollment token from stdin, never argv"
    )
    args = parser.parse_args()
    token = (
        sys.stdin.readline().strip() if args.token_stdin else getpass.getpass("Enrollment token: ")
    )
    try:
        register(args.api, token, args.output)
    except Exception:
        raise SystemExit(
            "Registration failed. Check HTTPS, token expiry and output permissions. Issue a new enrollment token if the previous request was consumed."
        ) from None
    print("Runner registered. Private identity saved; start the configured runner service.")


if __name__ == "__main__":
    main()
