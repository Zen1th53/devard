"""Bounded stateful HTTP workflows; response values never enter persisted evidence."""

import copy
import json
import math
import re
import time
from http.cookies import SimpleCookie
from urllib.parse import quote, unquote, urlencode, urlsplit

VARIABLE = re.compile(r"\{\{([A-Za-z_][A-Za-z0-9_]{0,63})\}\}")
NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
FORBIDDEN = {
    "authorization",
    "cookie",
    "host",
    "proxy-authorization",
    "connection",
    "content-length",
    "transfer-encoding",
}
DIAGNOSTICS = {
    "",
    "previous_step_failed",
    "missing_variable",
    "invalid_variable",
    "request_scope",
    "invalid_headers",
    "request_body_limit",
    "request_failed",
    "status_failed",
    "assertion_failed",
    "extraction_failed",
    "workflow_timeout",
    "script_failed",
}


class WorkflowError(ValueError):
    pass


def bounded(value, limit=65536):
    try:
        raw = json.dumps(value, allow_nan=False)
    except (ValueError, TypeError, RecursionError):
        raise WorkflowError("invalid_variable") from None
    if len(raw.encode()) > limit:
        raise WorkflowError("invalid_variable")
    return value


def header_name(value):
    return isinstance(value, str) and bool(
        re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,100}", value)
    )


def route_matches(route, path):
    # Both OpenAPI path parameters and workflow variables represent one path segment.
    normalized = VARIABLE.sub("asoc-variable", path)
    pattern = "^" + re.sub(r"\\\{[^}]+\\\}", r"[^/]+", re.escape(route)) + "$"
    return bool(re.fullmatch(pattern, normalized))


def validate_selector(selector):
    if not isinstance(selector, dict) or set(selector) - {
        "source",
        "pointer",
        "header",
        "cookie",
        "required",
        "default",
    }:
        raise ValueError("Invalid extraction selector")
    source = selector.get("source")
    if source == "json":
        pointer = selector.get("pointer")
        if (
            not isinstance(pointer, str)
            or len(pointer) > 1000
            or (pointer and not pointer.startswith("/"))
            or re.search(r"~(?![01])", pointer)
        ):
            raise ValueError("Use a JSON Pointer such as /data/id")
        if "header" in selector:
            raise ValueError("JSON selector cannot specify a header")
    elif source == "header":
        if not header_name(selector.get("header")) or "pointer" in selector:
            raise ValueError("Invalid response header selector")
    elif source == "cookie":
        if not header_name(selector.get("cookie")) or "pointer" in selector or "header" in selector:
            raise ValueError("Invalid cookie selector")
    else:
        raise ValueError("Extraction source must be json, header or cookie")
    if type(selector.get("required", True)) is not bool:
        raise ValueError("Extraction required must be boolean")
    bounded(selector.get("default"))


def compile_workflow(spec, *, external_variables=()):
    workflow = spec.get("x-asoc-workflow")
    if (
        not isinstance(workflow, dict)
        or set(workflow) - {"version", "variables", "steps"}
        or workflow.get("version") != 1
    ):
        raise ValueError("Expected x-asoc-workflow version 1")
    variables = workflow.get("variables", {})
    if (
        not isinstance(variables, dict)
        or len(variables) > 100
        or any(not isinstance(k, str) or not NAME.fullmatch(k) for k in variables)
    ):
        raise ValueError("Invalid workflow variables")
    bounded(variables)
    steps = workflow.get("steps")
    if not isinstance(steps, list) or not 1 <= len(steps) <= 100:
        raise ValueError("Workflow requires 1–100 steps")
    operations = []
    available = set(variables) | set(external_variables)
    scripted = False

    def references(value):
        if isinstance(value, str):
            return set(VARIABLE.findall(value))
        if isinstance(value, dict):
            return set().union(*(references(v) for v in value.values()))
        if isinstance(value, list):
            return set().union(*(references(v) for v in value))
        return set()

    for index, step in enumerate(steps, 1):
        if not isinstance(step, dict) or set(step) - {
            "name",
            "method",
            "path",
            "query",
            "headers",
            "body",
            "body_encoding",
            "scripts",
            "extract",
            "assertions",
            "expected_status",
            "on_failure",
            "always",
        }:
            raise ValueError("Invalid workflow step fields")
        scripts = step.get("scripts", {})
        if (
            not isinstance(scripts, dict)
            or set(scripts) - {"prerequest", "test"}
            or any(
                not isinstance(rows, list)
                or len(rows) > 20
                or any(not isinstance(code, str) for code in rows)
                or sum(len(code.encode()) for code in rows) > 65536
                for rows in scripts.values()
            )
        ):
            raise ValueError("Invalid Postman scripts")
        method, path = step.get("method"), step.get("path")
        if (
            method not in METHODS
            or not isinstance(path, str)
            or len(path) > 8192
            or not path.startswith("/")
            or path.startswith("//")
            or any(c in path for c in "?#\\\r\n\x00")
            or "{" in VARIABLE.sub("", path)
        ):
            raise ValueError("Invalid workflow method/path; use {{variable}} for dynamic segments")
        if not any(
            method.lower() in item and route_matches(route, path)
            for route, item in spec.get("paths", {}).items()
        ):
            raise ValueError("Workflow step is outside declared OpenAPI operations")
        if not isinstance(step.get("name", ""), str) or len(step.get("name", "")) > 120:
            raise ValueError("Invalid step name")
        if (
            step.get("on_failure", "stop") not in {"stop", "continue"}
            or type(step.get("always", False)) is not bool
        ):
            raise ValueError("Invalid step failure policy")
        headers, query = step.get("headers", {}), step.get("query", {})
        if (
            not isinstance(headers, dict)
            or len(headers) > 50
            or any(
                not header_name(k)
                or k.lower() in FORBIDDEN
                or not isinstance(v, str)
                or len(v) > 8192
                or any(c in v for c in "\r\n\x00")
                for k, v in headers.items()
            )
        ):
            raise ValueError(
                "Invalid workflow headers; authorization belongs to the target profile"
            )
        if (
            not isinstance(query, dict)
            or len(query) > 100
            or any(not isinstance(k, str) or len(k) > 200 for k in query)
        ):
            raise ValueError("Invalid workflow query")
        if step.get("body_encoding") not in (None, "upload"):
            raise ValueError("Invalid body encoding")
        if step.get("body_encoding") == "upload":
            try:
                from request_bodies import encode_upload
            except ImportError:
                from services.dast.request_bodies import encode_upload
            encode_upload(step.get("body"))
        bounded(step.get("body"), 100000 if step.get("body_encoding") else 65536)
        bounded(query)
        expected = step.get("expected_status", list(range(200, 300)))
        if (
            not isinstance(expected, list)
            or not 1 <= len(expected) <= 100
            or any(type(v) is not int or not 100 <= v <= 599 for v in expected)
        ):
            raise ValueError("Invalid expected HTTP statuses")
        extract = step.get("extract", {})
        if not isinstance(extract, dict) or len(extract) > 50:
            raise ValueError("Invalid extractions")
        for name, selector in extract.items():
            if not isinstance(name, str) or not NAME.fullmatch(name):
                raise ValueError("Invalid extracted variable name")
            validate_selector(selector)
        checks = step.get("assertions", [])
        if not isinstance(checks, list) or len(checks) > 50:
            raise ValueError("Invalid assertions")
        for check in checks:
            if (
                not isinstance(check, dict)
                or set(check) - {"source", "pointer", "header", "cookie", "operator", "value"}
                or check.get("operator") not in {"equals", "contains", "exists"}
            ):
                raise ValueError("Invalid assertion")
            validate_selector(
                {k: v for k, v in check.items() if k in {"source", "pointer", "header", "cookie"}}
            )
            if check["operator"] != "exists" and "value" not in check:
                raise ValueError("Assertion value required")
            bounded(check.get("value"))
        # Postman scripts can define variables dynamically; runtime still checks them.
        scripted = scripted or bool(scripts.get("prerequest"))
        needed = references({k: step.get(k) for k in ("path", "query", "headers", "body")})
        if not scripted and needed - available:
            raise ValueError(
                f"Шаг {index}: неизвестные переменные: {', '.join(sorted(needed - available))}"
            )
        scripted = scripted or bool(scripts.get("test"))
        needed = references(checks)
        if not scripted and needed - available:
            raise ValueError(
                f"Шаг {index}: неизвестные переменные проверки: {', '.join(sorted(needed - available))}"
            )
        available.update(extract)
        operations.append(
            {
                "method": method,
                "path": path,
                "target": path,
                "headers": headers,
                "body": None,
                "workflow": copy.deepcopy(step),
            }
        )
    return operations


def substitute(value, variables, *, path=False):
    if isinstance(value, list):
        return [substitute(v, variables) for v in value]
    if isinstance(value, dict):
        return {k: substitute(v, variables) for k, v in value.items()}
    if not isinstance(value, str):
        return value

    def get(name):
        if name not in variables:
            raise WorkflowError("missing_variable")
        return variables[name]

    exact = VARIABLE.fullmatch(value)
    if exact and not path:
        return copy.deepcopy(get(exact[1]))

    def replace(match):
        v = get(match[1])
        if not isinstance(v, (str, int, float, bool)) or (
            isinstance(v, float) and not math.isfinite(v)
        ):
            raise WorkflowError("invalid_variable")
        text = str(v)
        if path:
            # Prevent encoded slash/dot traversal from changing the approved route.
            decoded = text
            for _ in range(5):
                decoded = unquote(decoded)
            if decoded in {".", ".."} or any(c in decoded for c in "/\\\r\n\x00"):
                raise WorkflowError("request_scope")
            return quote(text, safe="")
        return text

    return VARIABLE.sub(replace, value)


def select(selector, headers, body):
    if selector["source"] == "cookie":
        values = []
        for key, value in headers:
            if key.lower() != "set-cookie":
                continue
            jar = SimpleCookie()
            jar.load(value)
            if selector["cookie"] in jar:
                cookie = jar[selector["cookie"]]
                if cookie["domain"] or cookie["path"] not in {"", "/"}:
                    raise LookupError()
                values.append(cookie.value)
        if len(values) != 1:
            raise LookupError()
        return values[0]
    if selector["source"] == "header":
        values = [v for k, v in headers if k.lower() == selector["header"].lower()]
        if len(values) != 1:
            raise LookupError()
        return values[0]
    value = json.loads(body)
    pointer = selector["pointer"]
    if pointer:
        for part in pointer[1:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if isinstance(value, list):
                if not re.fullmatch(r"0|[1-9][0-9]*", part):
                    raise LookupError()
                value = value[int(part)]
            elif isinstance(value, dict):
                value = value[part]
            else:
                raise LookupError()
    return bounded(value)


def execute_scripts(scripts, variables, response=None):
    try:
        try:
            from postman_scripts import run
        except ImportError:
            from services.dast.postman_scripts import run
        result = run(scripts, variables, response)
        if any(not NAME.fullmatch(k) for k in result):
            raise ValueError("invalid_variable")
        return bounded(result)
    except (ValueError, ImportError):
        raise WorkflowError("script_failed") from None


def execute(operations, variables, boundary, exclusions=(), timeout=1800, *, variables_out=None):
    try:
        from operations import excluded_path
    except ImportError:
        from services.dast.operations import excluded_path
    variables = copy.deepcopy(variables)
    evidence = []
    stopped = False
    deadline = time.monotonic() + timeout
    for op in operations:
        step = op.get("workflow", {})
        entry = {
            "path": op["path"],
            "method": op["method"],
            "status": None,
            "outcome": "skipped",
            "diagnostic": "",
            "assertions": [],
            "extracted": [],
        }
        evidence.append(entry)
        if stopped and not step.get("always"):
            entry["diagnostic"] = "previous_step_failed"
            continue
        before_variables = copy.deepcopy(variables)
        try:
            if time.monotonic() >= deadline:
                raise WorkflowError("workflow_timeout")
            if step.get("scripts", {}).get("prerequest"):
                variables = execute_scripts(step["scripts"]["prerequest"], variables)
            path = substitute(step.get("path", op["path"]), variables, path=True)
            parsed = urlsplit(path)
            decoded = path
            for _ in range(5):
                decoded = unquote(decoded)
            if (
                parsed.scheme
                or parsed.netloc
                or not path.startswith("/")
                or path.startswith("//")
                or any(c in decoded for c in "\\\r\n\x00")
                or any(p in {".", ".."} for p in decoded.split("/"))
                or excluded_path(exclusions, path)
            ):
                raise WorkflowError("request_scope")
            query = substitute(step.get("query", {}), variables)
            target = (
                path + ("?" + urlencode(query, doseq=True) if query else "")
                if step
                else op["target"]
            )
            if len(target) > 8192:
                raise WorkflowError("request_scope")
            headers = substitute(step.get("headers", op["headers"]), variables)
            if any(
                not isinstance(v, (str, int, float, bool))
                or any(c in str(v) for c in "\r\n\x00")
                or len(str(v)) > 8192
                or k.lower() in FORBIDDEN
                for k, v in headers.items()
            ):
                raise WorkflowError("invalid_headers")
            headers = {k: str(v) for k, v in headers.items()}
            body = step.get("body", op["body"])
            content_type = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
            if isinstance(body, str) and "application/json" in content_type:
                try:
                    body = json.loads(body)
                except ValueError:
                    raise WorkflowError("request_body_limit") from None
            body = substitute(body, variables)
            if step.get("body_encoding") == "upload":
                try:
                    from request_bodies import encode_upload
                except ImportError:
                    from services.dast.request_bodies import encode_upload
                body, upload_type = encode_upload(body)
                headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
                headers["Content-Type"] = upload_type
            elif body is not None:
                if not isinstance(body, str):
                    body = json.dumps(body, allow_nan=False)
                    if not content_type:
                        headers["Content-Type"] = "application/json"
                body = body.encode()
                if len(body) > 65536:
                    raise WorkflowError("request_body_limit")
            boundary.identity()
            status, response_headers, response_body, _ = boundary.fetch(
                target, op["method"], headers, body
            )
            entry["status"] = status
            if step.get("scripts", {}).get("test"):
                variables = execute_scripts(
                    step["scripts"]["test"],
                    variables,
                    {
                        "status": status,
                        "headers": response_headers,
                        "body": response_body.decode("utf-8", errors="replace"),
                    },
                )
            status_ok = status in step.get("expected_status", range(200, 300))
            for i, assertion in enumerate(step.get("assertions", [])):
                try:
                    observed = select(assertion, response_headers, response_body)
                    expected = substitute(assertion.get("value"), variables)
                    passed = assertion["operator"] == "exists" or (
                        type(observed) is type(expected) and observed == expected
                        if assertion["operator"] == "equals"
                        else expected in observed
                    )
                except (ValueError, LookupError, TypeError, RecursionError):
                    passed = False
                entry["assertions"].append({"index": i, "passed": bool(passed)})
            if not status_ok:
                raise WorkflowError("status_failed")
            if any(not a["passed"] for a in entry["assertions"]):
                raise WorkflowError("assertion_failed")
            captured = {}
            for name, selector in step.get("extract", {}).items():
                try:
                    captured[name] = select(selector, response_headers, response_body)
                except (ValueError, LookupError, TypeError, RecursionError):
                    if selector.get("required", True):
                        raise WorkflowError("extraction_failed") from None
                    captured[name] = selector.get("default")
            if len(variables.keys() | captured.keys()) > 100:
                raise WorkflowError("invalid_variable")
            bounded(variables | captured)
            variables.update(captured)
            entry["extracted"] = list(captured)
            entry["outcome"] = "passed"
        except Exception as error:
            variables = before_variables
            entry["outcome"] = "failed"
            entry["diagnostic"] = (
                str(error)
                if isinstance(error, WorkflowError) and str(error) in DIAGNOSTICS
                else "request_failed"
            )
            for name in step.get("extract", {}):
                variables.pop(name, None)
            if step.get("on_failure", "stop") == "stop":
                stopped = True
    if variables_out is not None:
        variables_out.clear()
        if all(step["outcome"] == "passed" for step in evidence):
            variables_out.update(variables)
    return evidence


def valid_evidence(evidence, operations):
    """Reject fabricated complete reports, unexpected fields and response-value leakage."""
    if not isinstance(evidence, list) or len(evidence) != len(operations):
        return False
    stopped = False
    for entry, op in zip(evidence, operations):
        if (
            not isinstance(entry, dict)
            or entry.get("path") != op["path"]
            or entry.get("method") != op["method"]
        ):
            return False
        step = op.get("workflow", {})
        if set(entry) == {"path", "method", "status"}:
            if step or type(entry["status"]) is not int or not 100 <= entry["status"] <= 599:
                return False
            continue  # Existing non-stateful worker receipts remain readable.
        if set(entry) != {
            "path",
            "method",
            "status",
            "outcome",
            "diagnostic",
            "assertions",
            "extracted",
        }:
            return False
        status = entry["status"]
        if status is not None and (type(status) is not int or not 100 <= status <= 599):
            return False
        outcome = entry["outcome"]
        if outcome not in {"passed", "failed", "skipped"} or entry["diagnostic"] not in DIAGNOSTICS:
            return False
        checks = entry["assertions"]
        expected = step.get("assertions", [])
        if (
            not isinstance(checks, list)
            or len(checks) not in {0, len(expected)}
            or any(
                not isinstance(c, dict)
                or set(c) != {"index", "passed"}
                or type(c["index"]) is not int
                or c["index"] != i
                or type(c["passed"]) is not bool
                for i, c in enumerate(checks)
            )
        ):
            return False
        if not isinstance(entry["extracted"], list) or entry["extracted"] not in [
            [],
            list(step.get("extract", {})),
        ]:
            return False
        if stopped and not step.get("always") and outcome != "skipped":
            return False
        if outcome == "skipped":
            if (
                not stopped
                or step.get("always")
                or status is not None
                or checks
                or entry["extracted"]
                or entry["diagnostic"] != "previous_step_failed"
            ):
                return False
        elif outcome == "passed":
            if (
                status not in step.get("expected_status", range(200, 300))
                or entry["diagnostic"]
                or len(checks) != len(expected)
                or not all(c["passed"] for c in checks)
                or entry["extracted"] != list(step.get("extract", {}))
            ):
                return False
        else:
            if (
                not entry["diagnostic"]
                or entry["diagnostic"] == "previous_step_failed"
                or entry["extracted"]
            ):
                return False
            if step.get("on_failure", "stop") == "stop":
                stopped = True
    return True
