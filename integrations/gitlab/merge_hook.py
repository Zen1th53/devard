#!/opt/gitlab/embedded/bin/python3
"""Managed GitLab pre-receive hook. Fail closed for the configured target refs.

Install alongside a mode-0600 appsec.json using the administrator installer.
No project checkout, imports or user-supplied URLs are used. Unmanaged refs pass.
"""

import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

SHA = re.compile(r"[a-f0-9]{40}")
MARKER = re.compile(r"^APPSEC-MERGE ([a-f0-9-]{36}) ([A-Za-z0-9_-]{43})$", re.MULTILINE)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def verify(config, lines, environ, git):
    managed = set("refs/heads/" + r for r in config["target_refs"])
    updates = [line.split() for line in lines]
    selected = [u for u in updates if len(u) == 3 and u[2] in managed]
    if not selected:
        return
    if len(updates) != 1 or len(selected) != 1:
        raise ValueError("Multiple ref updates")
    old, new, ref = selected[0]
    if not SHA.fullmatch(old) or not SHA.fullmatch(new) or "0" * 40 in {old, new}:
        raise ValueError("Invalid ref update")
    if (
        environ.get("GL_ID") != "user-" + str(config["bot_user_id"])
        or environ.get("GL_REPOSITORY") != "project-" + str(config["remote_project_id"])
        or environ.get("GL_PROTOCOL") != "web"
    ):
        raise ValueError("Merge must use the AppSec broker")
    parents = git("%P", new).strip().split()
    if len(parents) != 2 or parents[0] != old:
        raise ValueError("A two-parent merge against the current target is required")
    matches = MARKER.findall(git("%B", new))
    if len(matches) != 1:
        raise ValueError("Missing merge permit")
    attempt, nonce = matches[0]
    body = json.dumps(
        {
            "attempt_id": attempt,
            "nonce": nonce,
            "project_id": config["project_id"],
            "gl_repository": environ["GL_REPOSITORY"],
            "gl_id": environ["GL_ID"],
            "protocol": environ["GL_PROTOCOL"],
            "ref": ref,
            "old_sha": old,
            "new_sha": new,
            "parents": parents,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    signature = hmac.new(config["hook_key"].encode(), body, hashlib.sha256).hexdigest()
    request = urllib.request.Request(
        config["permit_url"],
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "X-AppSec-Hook-Signature": signature},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(request, timeout=8) as response:
        result = json.loads(response.read(8193))
        if response.status != 200 or result != {"allow": True}:
            raise ValueError("Permit denied")


def main():
    try:
        config = json.loads(Path(__file__).with_name("appsec.json").read_text())

        def git(format_, sha):
            return subprocess.check_output(
                ["/opt/gitlab/embedded/bin/git", "show", "-s", "--format=" + format_, sha],
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=5,
            )

        verify(config, sys.stdin.readlines(), os.environ, git)
    except Exception as exc:
        # Do not expose a capability, HMAC key, credential or server error to Git clients.
        print(
            "GL-HOOK-ERR: AppSec merge denied. Use AppSec and obtain a fresh passing gate; check Security Holds. ["
            + type(exc).__name__
            + "]",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
