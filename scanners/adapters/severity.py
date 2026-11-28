"""Severity from validated upstream CVSS vectors; never infer risk from advisory prose."""

from .source_checks import LEVELS


def cvss_rating(kind, vector):
    from cvss import CVSS2, CVSS3, CVSS4
    from cvss.exceptions import CVSSError

    parsers = {"CVSS_V2": CVSS2, "CVSS_V3": CVSS3, "CVSS_V4": CVSS4}
    if not isinstance(kind, str) or kind not in parsers or not isinstance(vector, str) or len(vector) > 2000:
        return None
    if kind == "CVSS_V3" and not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    if kind == "CVSS_V4" and not vector.startswith("CVSS:4.0/"):
        return None
    try:
        parsed = parsers[kind](vector)
        score = float(parsed.scores()[0])
        level = parsed.severities()[0].lower()
        return (score, level) if level in LEVELS else None
    except (CVSSError, ValueError, TypeError, KeyError, ArithmeticError):
        return None


def osv_label(advisory):
    label = str((advisory.get("database_specific") or {}).get("severity", "")).lower()
    label = {"moderate": "medium"}.get(label, label)
    return label if label in LEVELS else "unknown"


def osv_severity(advisory):
    candidates = [osv_label(advisory)]
    for row in advisory.get("severity") or []:
        if not isinstance(row, dict):
            continue
        rating = cvss_rating(row.get("type"), row.get("score"))
        if rating and rating[1] in LEVELS:
            candidates.append(rating[1])
    return max(candidates, key=LEVELS.index, default="unknown")
