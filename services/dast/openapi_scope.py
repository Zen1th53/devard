"""Classify imported API paths without resolving references or making requests."""

import re
from collections import Counter
from dataclasses import dataclass

METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace", "connect"}
PATH_METADATA = {"$ref", "summary", "description", "parameters", "servers"}
LITERAL_PATH = re.compile(r"/[a-zA-Z0-9_./~-]*")
STATEFUL_SEGMENTS = ("logout", "delete", "payment", "charge")


@dataclass
class Scope:
    paths: list[str]
    eligible_gets: int
    skipped: dict[str, int]


def exclusion(path, item, operation):
    if (
        not LITERAL_PATH.fullmatch(path)
        or "//" in path
        or any(segment in {".", ".."} for segment in path.split("/"))
    ):
        return "nonliteral_path"
    if any(word in path.lower() for word in STATEFUL_SEGMENTS):
        return "excluded_path"
    if not isinstance(operation, dict):
        return "invalid_operation"
    if "$ref" in item or "$ref" in operation:
        return "unresolved_reference"
    supplied = operation.get("x-asoc-request", {})
    if isinstance(supplied, dict) and any(
        supplied.get(key) for key in ("query", "headers", "body")
    ):
        return "requires_input"
    if item.get("parameters") or operation.get("parameters") or "requestBody" in operation:
        return "requires_input"
    return None


def classify(spec):
    paths = {"/"}
    eligible = 0
    skipped = Counter()
    omitted = spec.get("x-asoc-postman-skipped", 0)
    if type(omitted) is int and omitted > 0:
        skipped["postman_inputs"] = omitted
    for path, item in sorted(spec.get("paths", {}).items()):
        if not isinstance(item, dict):
            skipped["invalid_operation"] += 1
            continue
        if "$ref" in item and "get" not in item:
            skipped["unresolved_reference"] += 1
        unknown = [
            key for key in item if key not in METHODS | PATH_METADATA and not key.startswith("x-")
        ]
        if unknown:
            skipped["unsupported_method"] += len(unknown)
        for method in sorted(METHODS.intersection(item)):
            reason = (
                exclusion(path, item, item[method]) if method == "get" else "unsupported_method"
            )
            if reason:
                skipped[reason] += 1
            elif path not in paths and len(paths) >= 100:
                skipped["path_limit"] += 1
            else:
                paths.add(path)
                eligible += 1
    return Scope(sorted(paths), eligible, dict(skipped))


def scenario_paths(spec):
    order = spec.get("x-asoc-get-sequence", [])
    if not isinstance(order, list) or len(order) > 100:
        return []
    eligible = set(classify(spec).paths)
    return [
        path
        for path in order
        if isinstance(path, str)
        and path in eligible
        and "get" in spec.get("paths", {}).get(path, {})
        and not exclusion(path, spec["paths"][path], spec["paths"][path]["get"])
    ]
