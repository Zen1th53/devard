"""Canonical method/path rules used before an approved HTTP request is sent."""

import re
from urllib.parse import unquote, urlsplit

METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}


def validate(policy):
    if not isinstance(policy, dict) or set(policy) != {"methods", "allow_paths", "deny_paths"}:
        raise ValueError("Specify allowed methods, paths and excluded paths")
    methods = policy["methods"]
    if (
        not isinstance(methods, list)
        or not methods
        or any(not isinstance(m, str) or m not in METHODS for m in methods)
    ):
        raise ValueError("Invalid HTTP methods")
    for key in ("allow_paths", "deny_paths"):
        paths = policy[key]
        if not isinstance(paths, list) or len(paths) > 100 or (key == "allow_paths" and not paths):
            raise ValueError("Specify at least one allowed path")
        for path in paths:
            if (
                not isinstance(path, str)
                or not re.fullmatch(r"/[A-Za-z0-9_./~{}-]*\*?", path)
                or ".." in path
                or "//" in path
            ):
                raise ValueError("Use absolute paths, {parameter}, or a trailing *")
    return policy


def matches(pattern, path):
    expression = re.escape(pattern)
    expression = re.sub(r"\\\{[A-Za-z_][A-Za-z0-9_]*\\\}", "[^/]+", expression)
    if expression.endswith(r"\*"):
        expression = expression[:-2] + ".*"
    return re.fullmatch(expression, path) is not None


def permits(policy, method, target):
    validate(policy)
    parsed = urlsplit(target)
    if parsed.scheme or parsed.netloc or parsed.fragment or not target.startswith("/"):
        return False
    path = parsed.path
    for _ in range(4):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    if (
        "%" in path
        or "\\" in path
        or "//" in path
        or any(ord(c) < 32 for c in path)
        or any(p in {".", ".."} for p in path.split("/"))
    ):
        return False
    return (
        method in policy["methods"]
        and any(matches(p, path) for p in policy["allow_paths"])
        and not any(matches(p, path) for p in policy["deny_paths"])
    )
