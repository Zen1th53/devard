"""Convert a v2.1 collection into the literal routes supported by the passive collector."""

import re
from urllib.parse import urlsplit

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
    if node.get("event") or node.get("script") or node.get("protocolProfileBehavior"):
        raise ValidationError("Postman scripts and protocol overrides are unsupported")
    if node.get("auth") not in (None, {"type": "noauth"}):
        raise ValidationError("Use the approved target authentication profile")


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
    count = 0
    skipped = 0

    def walk(items, depth):
        nonlocal count, skipped
        if depth > 16 or not isinstance(items, list):
            raise ValidationError("Invalid Postman folder")
        for item in items:
            count += 1
            if count > 500 or not isinstance(item, dict):
                raise ValidationError("Postman collection exceeds the item limit")
            check_options(item)
            if "item" in item and "request" not in item:
                if item.get("variable"):
                    raise ValidationError("Folder-scoped variables are unsupported")
                walk(item["item"], depth + 1)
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
                or req.get("body")
                or req.get("header")
                or parsed.query
                or parsed.fragment
                or structured.get("query")
                or structured.get("variable")
                or "{{" in path
                or ":" in path
                or item.get("variable")
                or item.get("item")
            ):
                skipped += 1
                continue
            paths.setdefault(path, {})[method] = {}
            if method == "get":
                order.append(path)

    walk(collection.get("item"), 0)
    if not count:
        raise ValidationError("Empty Postman collection")
    return {
        "openapi": "3.1.0",
        "paths": paths,
        "x-asoc-postman-skipped": skipped,
        "x-asoc-get-sequence": order,
    }
