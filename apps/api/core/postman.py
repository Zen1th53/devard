"""Convert a v2.1 collection into the literal routes supported by the passive collector."""

import re
from urllib.parse import parse_qsl, urlencode, urlsplit

from rest_framework.exceptions import ValidationError

from services.dast.openapi_scope import METHODS

SCHEMAS = {
    "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
    "https://schema.postman.com/json/collection/v2.1.0/collection.json",
    "https://schema.postman.com/collection/json/v2.1.0/draft-07/collection.json",
}
BASE = re.compile(r"^\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}(?=/|$)")


def variables(rows):
    if not isinstance(rows, list) or len(rows) > 100:
        raise ValidationError("Invalid Postman variables")
    values = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("key"), str):
            raise ValidationError("Invalid Postman variable")
        if row.get("enabled") is False or row.get("disabled") is True:
            continue
        if row["key"] in values:
            raise ValidationError("Duplicate Postman variable")
        values[row["key"]] = row.get("value")
    return values


def check_options(node):
    if node.get("script") or node.get("protocolProfileBehavior"):
        raise ValidationError("Postman scripts and protocol overrides are unsupported")
    if node.get("auth") not in (None, {"type": "noauth"}):
        raise ValidationError("Use the approved target authentication profile")


def hooks(node):
    result = {"prerequest": [], "test": []}
    events = node.get("event", [])
    if not isinstance(events, list) or len(events) > 20:
        raise ValidationError("Invalid Postman events")
    for event in events:
        if not isinstance(event, dict) or event.get("listen") not in result:
            raise ValidationError("Unsupported Postman event")
        if event.get("disabled"):
            continue
        script = event.get("script", {})
        code = script.get("exec") if isinstance(script, dict) else None
        if isinstance(code, list) and all(isinstance(line, str) for line in code):
            code = "\n".join(code)
        if not isinstance(code, str) or len(code.encode()) > 65536:
            raise ValidationError("Invalid Postman script")
        result[event["listen"]].append(code)
    return result


def check_structured_url(url, parsed, base_match):
    def components(value, separator):
        if isinstance(value, list) and all(isinstance(v, str) for v in value):
            return separator.join(value)
        return value

    host = components(url.get("host"), ".")
    path = components(url.get("path"), "/")
    if (
        (
            host is not None
            and host != parsed.hostname
            and not (base_match and host == base_match[0])
        )
        or ("protocol" in url and url["protocol"] != parsed.scheme)
        or ("port" in url and str(url["port"]) != str(parsed.port))
        or (
            path is not None
            and (not isinstance(path, str) or "/" + path.lstrip("/") != (parsed.path or "/"))
        )
        or url.get("auth")
    ):
        raise ValidationError("Postman URL components disagree with the raw URL")


def convert(collection, environment, origin):
    if (
        not isinstance(collection, dict)
        or not isinstance(collection.get("info"), dict)
        or collection["info"].get("schema") not in SCHEMAS
        or not isinstance(environment, dict)
    ):
        raise ValidationError("Expected a Postman Collection v2.1 and an optional environment")
    check_options(collection)
    values = variables(collection.get("variable", [])) | variables(environment.get("values", []))
    approved = urlsplit(origin)
    paths = {}
    order = []
    operations = []
    workflow_steps = []

    def has_scripts(node, depth=0):
        if depth > 16 or not isinstance(node, dict):
            return False
        children = node.get("item", [])
        return bool(node.get("event")) or (
            isinstance(children, list) and any(has_scripts(child, depth + 1) for child in children)
        )

    scripted = has_scripts(collection)
    stateful = bool(collection.get("x-asoc-workflow")) or scripted
    count = 0
    skipped = 0

    def walk(items, depth, inherited):
        nonlocal count, skipped, stateful
        if depth > 16 or not isinstance(items, list):
            raise ValidationError("Invalid Postman folder")
        for item in items:
            count += 1
            if count > 500 or not isinstance(item, dict):
                raise ValidationError("Postman collection exceeds the item limit")
            check_options(item)
            own_hooks = hooks(item)
            combined = {key: inherited[key] + own_hooks[key] for key in inherited}
            if "item" in item and "request" not in item:
                if item.get("variable"):
                    raise ValidationError("Folder-scoped variables are unsupported")
                walk(item["item"], depth + 1, combined)
                continue
            req = item.get("request")
            if isinstance(req, str):
                req = {"method": "GET", "url": req}
            if not isinstance(req, dict) or not isinstance(req.get("method"), str):
                raise ValidationError("Invalid Postman request")
            check_options(req)
            url = req.get("url")
            structured = url if isinstance(url, dict) else {}
            raw = structured.get("raw") if isinstance(url, dict) else url
            if not isinstance(raw, str) or any(c.isspace() or ord(c) < 32 for c in raw):
                raise ValidationError("Postman requests require a literal URL")
            match = BASE.match(raw)
            if match:
                if values.get(match[1]) != origin.rstrip("/"):
                    raise ValidationError("Base URL variable must match the approved origin")
                raw = origin.rstrip("/") + raw[match.end() :]
            try:
                parsed = urlsplit(raw)
            except ValueError:
                raise ValidationError("Invalid Postman URL") from None
            if (parsed.scheme, parsed.netloc) != (approved.scheme, approved.netloc):
                raise ValidationError("Postman request outside the approved target")
            check_structured_url(structured, parsed, match)
            path = parsed.path or "/"
            method = req["method"].lower()
            if (
                method not in METHODS
                or parsed.fragment
                or structured.get("variable")
                or ":" in path
                or item.get("variable")
                or item.get("item")
            ):
                skipped += 1
                continue

            def expand(value):
                if not isinstance(value, str):
                    raise ValidationError("Expected literal Postman value")

                def substitute(match):
                    if scripted:
                        return "{{" + match[1] + "}}"
                    replacement = values.get(match[1])
                    if not isinstance(replacement, (str, int, float, bool)):
                        stateful_value = "{{" + match[1] + "}}"
                        return stateful_value
                    return str(replacement)

                result = re.sub(r"\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}", substitute, value)
                if "{{" in re.sub(r"\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}", "", result):
                    raise ValidationError("Invalid Postman variable syntax")
                return result

            query = {}
            for key, value in parse_qsl(parsed.query, keep_blank_values=True):
                query.setdefault(key, []).append(expand(value))
            headers = {}
            for header in req.get("header", []):
                if not isinstance(header, dict):
                    raise ValidationError("Invalid Postman header")
                if not header.get("disabled"):
                    headers[header.get("key", "")] = expand(header.get("value", ""))
            body = req.get("body", {})
            content = None
            upload = False
            if body:
                if not isinstance(body, dict):
                    raise ValidationError("Invalid Postman body")
                if body.get("mode") == "raw":
                    content = expand(body.get("raw", ""))
                    if body.get("options", {}).get("raw", {}).get("language") == "json":
                        headers.setdefault("Content-Type", "application/json")
                elif body.get("mode") == "urlencoded":
                    content = urlencode(
                        [
                            (row["key"], expand(row.get("value", "")))
                            for row in body.get("urlencoded", [])
                            if not row.get("disabled")
                        ]
                    )
                    headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
                elif body.get("mode") in {"file", "formdata"}:
                    from services.dast.request_bodies import encode_upload

                    try:
                        encode_upload(body)
                    except ValueError as exc:
                        raise ValidationError(str(exc)) from None
                    content = body
                    upload = True
                    stateful = True
                else:
                    skipped += 1
                    continue
            request = {"query": query, "headers": headers, "body": content}
            # Preserve each request separately, including repeated endpoints with different bodies.
            route = re.sub(r"\{\{([A-Za-z_][A-Za-z0-9_]*)\}\}", r"{\1}", path)
            paths.setdefault(route, {})[method] = {"x-asoc-request": request}
            step = {"name": item.get("name", ""), "method": method.upper(), "path": path, **request}
            if any(combined.values()):
                step["scripts"] = combined
                stateful = True
            if upload:
                step["body_encoding"] = "upload"
            if item.get("x-asoc-extract"):
                step["extract"] = item["x-asoc-extract"]
            if item.get("x-asoc-assertions"):
                step["assertions"] = item["x-asoc-assertions"]
            workflow_steps.append(step)
            stateful |= "{{" in str(step) or "extract" in step or "assertions" in step
            operations.append({"method": method.upper(), "path": path, "request": request})
            if method == "get":
                order.append(path)

    walk(collection.get("item"), 0, hooks(collection))
    if not count:
        raise ValidationError("Empty Postman collection")
    converted = {
        "openapi": "3.1.0",
        "paths": paths,
        "x-asoc-postman-skipped": skipped,
        "x-asoc-get-sequence": order,
        "x-asoc-operation-sequence": operations,
    }

    if stateful:
        converted.pop("x-asoc-operation-sequence", None)
        converted["x-asoc-get-sequence"] = [path for path in order if "{{" not in path]
        converted["x-asoc-workflow"] = collection.get("x-asoc-workflow") or {
            "version": 1,
            "variables": values,
            "steps": workflow_steps,
        }
    return converted
