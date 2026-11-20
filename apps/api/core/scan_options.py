"""Bounded manual analysis scope, shared with the isolated runner."""

import re

from scanners.adapters.semgrep.parser import RULES

SCANNERS = frozenset({"semgrep", "gitleaks", "syft", "grype", "trivy", "osv", "checkov"})


def exclusions(value):
    if not isinstance(value, list) or len(value) > 20:
        raise ValueError("At most 20 Semgrep exclusions are accepted")
    for path in value:
        if (
            not isinstance(path, str)
            or not 1 <= len(path) <= 200
            or path.startswith(("/", "-", "~"))
            or "\\" in path
            or ":" in path
            or ".." in path
            or any(ord(c) < 32 or ord(c) == 127 for c in path)
            or not re.fullmatch(r"[\w./*?\[\]{}!, @+-]+", path)
        ):
            raise ValueError("Exclusions must be bounded relative file globs without traversal")
    return sorted(set(value))


def selection(value):
    if (
        not isinstance(value, list)
        or not value
        or len(value) > len(SCANNERS)
        or any(not isinstance(s, str) or s not in SCANNERS for s in value)
        or len(set(value)) != len(value)
    ):
        raise ValueError("Select one or more supported scanners without duplicates")
    return sorted(value)


def selected_rules(value):
    if (
        not isinstance(value, list)
        or not 1 <= len(value) <= len(RULES)
        or any(not isinstance(rule, str) or rule not in RULES for rule in value)
        or len(set(value)) != len(value)
    ):
        raise ValueError("Select one or more distinct rules from the approved Semgrep profile")
    return sorted(value)
