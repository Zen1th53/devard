#!/usr/bin/env python3
"""Python 3 stdlib CI client. Finite polling, exact context, no token output or redirects."""

import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


class Failure(Exception):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


def origin(value):
    parsed = urllib.parse.urlsplit(value)
    local = os.environ.get("APPSEC_CI_LOCAL_HTTP") == "1" and parsed.hostname in {
        "127.0.0.1",
        "::1",
    }
    if (
        (parsed.scheme != "https" and not (local and parsed.scheme == "http"))
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise Failure("HTTPS origin required")
    return value.rstrip("/")


def context_from_env(env):
    try:
        mr = env["CI_PIPELINE_SOURCE"] == "merge_request_event" and bool(
            env.get("APPSEC_OIDC_TOKEN")
        )
        tag = bool(env.get("CI_COMMIT_TAG"))
        if (env["CI_PIPELINE_SOURCE"] != "push" and not mr) or (
            tag and not env.get("APPSEC_OIDC_TOKEN")
        ):
            raise ValueError()
        if mr and env.get("CI_MERGE_REQUEST_EVENT_TYPE", "detached") != "detached":
            raise ValueError()
        if not mr and env.get("CI_COMMIT_REF_PROTECTED") != "true":
            raise ValueError()
        context = {
            "instance_url": origin(env["CI_SERVER_URL"]),
            "remote_project_id": int(env["CI_PROJECT_ID"]),
            "pipeline_id": int(env["CI_PIPELINE_ID"]),
            "ref": env["CI_MERGE_REQUEST_SOURCE_BRANCH_NAME"] if mr else env["CI_COMMIT_REF_NAME"],
            "commit_sha": env["CI_COMMIT_SHA"],
            "source": "merge_request_event" if mr else "push",
        }
        if tag:
            if env["CI_COMMIT_TAG"] != env["CI_COMMIT_REF_NAME"]:
                raise ValueError()
            context["ref_type"] = "tag"
        if mr:
            context.update(
                mr_iid=int(env["CI_MERGE_REQUEST_IID"]),
                target_ref=env["CI_MERGE_REQUEST_TARGET_BRANCH_NAME"],
            )
        if min(context["remote_project_id"], context["pipeline_id"]) < 1 or not re.fullmatch(
            r"[a-f0-9]{40}", context["commit_sha"]
        ):
            raise ValueError()
        return context
    except (KeyError, ValueError):
        raise Failure(
            "Only protected branch/tag push and same-project detached MR pipelines are supported"
        ) from None


def request(base, token, path, payload=None, timeout=20):
    body = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        base + "/api/v1" + path,
        data=body,
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
    )
    # No proxy inheritance: CI token goes only to the configured API origin.
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as response:
            raw = response.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                raise Failure("API response too large")
            return json.loads(raw)
    except urllib.error.HTTPError as exc:
        raise Failure("API rejected CI check (HTTP " + str(exc.code) + ")") from None
    except (OSError, ValueError):
        raise Failure("API unavailable or invalid response") from None


def validate(result, context, check_id=None, policy_hash=None):
    # Only the API can capture detached MR target identity. It is pinned after the
    # initial response and cannot change while polling this check.
    expected = context
    if context.get("source") == "merge_request_event" and "target_sha" not in context:
        captured = result.get("context", {}).get("target_sha") if isinstance(result, dict) else None
        if not isinstance(captured, str) or not re.fullmatch(r"[a-f0-9]{40}", captured):
            raise Failure("MR target SHA was not captured by the API")
        expected = {**context, "target_sha": captured}
    if (
        not isinstance(result, dict)
        or result.get("context") != expected
        or not re.fullmatch(r"[a-f0-9-]{36}", result.get("id", ""))
        or not re.fullmatch(r"[a-f0-9]{64}", result.get("policy_sha256", ""))
        or (check_id is not None and result["id"] != check_id)
        or (policy_hash is not None and result["policy_sha256"] != policy_hash)
        or result.get("status") not in {"pending", "pass", "fail", "error", "expired"}
    ):
        raise Failure("CI result context or policy mismatch")
    if result["status"] == "pass" and (
        not result.get("gate_id") or not result.get("run_id") or not result.get("expires_at")
    ):
        raise Failure("Incomplete pass result")
    if result["status"] == "pass":
        try:
            expires = datetime.fromisoformat(result["expires_at"].replace("Z", "+00:00"))
            if expires.tzinfo is None or expires <= datetime.now(timezone.utc):
                raise ValueError()
        except (ValueError, TypeError, AttributeError):
            raise Failure("Expired or invalid pass result") from None
    return result


def run(env=os.environ):
    context = context_from_env(env)
    try:
        base = origin(env["APPSEC_API_URL"])
        oidc = bool(env.get("APPSEC_OIDC_TOKEN"))
        token = env["APPSEC_OIDC_TOKEN"] if oidc else env["APPSEC_CI_TOKEN"]
        if oidc:
            project = env["APPSEC_PROJECT_ID"]
            if not re.fullmatch(r"[a-f0-9-]{36}", project) or not 100 < len(token) <= 16384:
                raise ValueError()
            checks_path = "/ci/projects/" + project + "/checks"
        else:
            checks_path = "/ci/checks"
            if not re.fullmatch(r"asoc_ci_[A-Za-z0-9_-]{43}", token):
                raise ValueError()
        budget = int(env.get("APPSEC_CI_TIMEOUT", "1200"))
        if not 1 <= budget <= 1800:
            raise ValueError()
    except (KeyError, ValueError):
        raise Failure("Set APPSEC_API_URL, APPSEC_CI_TOKEN and timeout 1..1800 seconds") from None
    deadline = time.monotonic() + budget
    result = validate(request(base, token, checks_path, context, timeout=min(20, budget)), context)
    context = result["context"]
    check_id, policy_hash = result["id"], result["policy_sha256"]
    dependency_file = Path(env.get("APPSEC_DEPENDENCY_EVIDENCE", "appsec-dependencies.json"))
    dependency_payload = None
    if dependency_file.is_file():
        if dependency_file.stat().st_size > 900 * 1024:
            raise Failure("Dependency evidence exceeds 900 KiB")
        dependency_payload = json.loads(dependency_file.read_text())
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise Failure("CI gate timeout")
        result = validate(
            request(base, token, checks_path + "/" + check_id, timeout=min(20, remaining)),
            context,
            check_id,
            policy_hash,
        )
        if result.get("run_id") and dependency_payload is not None:
            request(base, token, checks_path + "/" + check_id + "/dependency-resolution", dependency_payload, timeout=min(20, remaining))
            dependency_payload = None
        if result["status"] != "pending":
            # Fixed artifact name; contains only safe IDs/context, never credentials/source.
            Path("appsec-gate.json").write_text(json.dumps(result, indent=2) + "\n")
            print("AppSec gate: " + result["status"])
            return 0 if result["status"] == "pass" else 1
        time.sleep(min(3, max(0, deadline - time.monotonic())))


if __name__ == "__main__":
    try:
        sys.exit(run())
    except Failure as exc:
        print("AppSec gate error: " + str(exc), file=sys.stderr)
        sys.exit(2)
