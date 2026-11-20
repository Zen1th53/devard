"""Only allowlisted, redacted Gitleaks fields cross the runner/API boundary."""

import hashlib
import hmac
import json
import re
import tomllib
from pathlib import Path

MAX_REPORT = 20 * 1024 * 1024
PARSER_VERSION = "gitleaks-redacted-v2"
RULES_PATH = Path(__file__).with_name("gitleaks.toml")
RULES = {
    rule["id"]: rule.get("description", rule["id"])
    for rule in tomllib.loads(RULES_PATH.read_text())["rules"]
}
HEX = re.compile(r"^[a-f0-9]{64}$")


class ParseError(ValueError):
    pass


def redact(raw, paths, key, key_id, version):
    """Trusted runner only: plaintext lives in scanner tmpfs and bounded process memory."""
    try:
        if len(raw) > MAX_REPORT or not HEX.fullmatch(key_id):
            raise ValueError()
        rows = json.loads(raw)
        if not isinstance(rows, list) or len(rows) > 100000:
            raise ValueError()
        findings = []
        for row in rows:
            path = row["File"].removeprefix("/input/").removeprefix("./")
            archived = path not in paths and "!" in path
            if archived:
                # Report the tracked container. Archive member names can contain secrets
                # and their line numbers have no meaning in the outer archive.
                while "!" in path and path not in paths:
                    path = path.rsplit("!", 1)[0]
            secret = row["Secret"]
            rule = row["RuleID"]
            start, end = row["StartLine"], row["EndLine"]
            if (
                path not in paths
                or rule not in RULES
                or not isinstance(secret, str)
                or not secret
                or len(secret) > 1024 * 1024
                or secret in path
                or type(start) is not int
                or type(end) is not int
                or not 1 <= start <= end
            ):
                raise ValueError()
            findings.append(
                {
                    "rule_id": rule,
                    "path": path,
                    "start_line": None if archived else start,
                    "end_line": None if archived else end,
                    "secret_hmac": hmac.new(
                        bytes.fromhex(key), secret.encode(), hashlib.sha256
                    ).hexdigest(),
                    "secret": "[REDACTED]",
                }
            )
        return json.dumps(
            {
                "scanner": "gitleaks",
                "scanner_version": version,
                "key_id": key_id,
                "findings": findings,
            }
        ).encode()
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ParseError("redaction_failed") from None


def parse(report, manifest, version, key_id):
    try:
        if len(report) > MAX_REPORT:
            raise ValueError()
        data = json.loads(report)
        if (
            set(data) != {"scanner", "scanner_version", "key_id", "findings"}
            or data["scanner"] != "gitleaks"
            or data["scanner_version"] != version
            or data["key_id"] != key_id
            or not HEX.fullmatch(key_id)
            or not isinstance(data["findings"], list)
            or len(data["findings"]) > 100000
        ):
            raise ValueError()
        files = {entry["path"]: entry["bytes"] for entry in manifest}
        results = []
        for index, item in enumerate(data["findings"]):
            start, end = item["start_line"], item["end_line"]
            file_size = files.get(item["path"], -1)
            valid_location = (start is None and end is None) or (
                type(start) is int and type(end) is int and 1 <= start <= end <= file_size + 1
            )
            if (
                set(item) != {"rule_id", "path", "start_line", "end_line", "secret_hmac", "secret"}
                or item["secret"] != "[REDACTED]"
                or item["path"] not in files
                or item["rule_id"] not in RULES
                or not HEX.fullmatch(item["secret_hmac"])
                or not valid_location
            ):
                raise ValueError()
            results.append(
                {
                    "result_index": index,
                    "rule_id": item["rule_id"],
                    "path": item["path"],
                    "start_line": item["start_line"],
                    "end_line": item["end_line"],
                    "context_sha256": item["secret_hmac"],
                    "snippet": "[REDACTED]",
                    "title": RULES[item["rule_id"]],
                    "severity": "high",
                    "original_severity": "high",
                }
            )
        return results, "complete"
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ParseError("invalid_redacted_report") from None
