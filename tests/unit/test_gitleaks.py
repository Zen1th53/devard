import hashlib
import hmac
import json

import pytest

from scanners.adapters.gitleaks.parser import ParseError, parse, redact

SECRET = "synthetic-credential-for-tests-only"
KEY = "12" * 32
KEY_ID = hashlib.sha256(bytes.fromhex(KEY)).hexdigest()


def raw(**changes):
    row = {
        "RuleID": "github-pat",
        "File": "/input/config.env",
        "Secret": SECRET,
        "Match": "token=" + SECRET,
        "StartLine": 1,
        "EndLine": 1,
        "Message": SECRET,
        "Author": SECRET,
    }
    return json.dumps([{**row, **changes}]).encode()


def test_allowlisted_fields_only_and_hmac_identity():
    safe = redact(raw(), {"config.env"}, KEY, KEY_ID, "8.30.1")
    from pathlib import Path

    from jsonschema import Draft202012Validator

    schema = json.loads(Path("packages/contracts/gitleaks-report.schema.json").read_text())
    Draft202012Validator(schema).validate(json.loads(safe))
    assert SECRET.encode() not in safe
    assert b"Match" not in safe and b"Author" not in safe
    expected = hmac.new(bytes.fromhex(KEY), SECRET.encode(), hashlib.sha256).hexdigest()
    rows, coverage = parse(safe, [{"path": "config.env", "bytes": 200}], "8.30.1", KEY_ID)
    assert coverage == "complete"
    assert rows[0]["context_sha256"] == expected
    assert rows[0]["snippet"] == "[REDACTED]"
    different = json.loads(redact(raw(), {"config.env"}, "34" * 32, KEY_ID, "8.30.1"))
    assert different["findings"][0]["secret_hmac"] != expected


@pytest.mark.parametrize(
    "changes",
    [
        {"File": "../outside"},
        {"File": "/etc/passwd"},
        {"Secret": ""},
        {"RuleID": "untrusted-rule"},
        {"StartLine": 0},
        {"EndLine": True},
        {"File": "/input/" + SECRET},
    ],
)
def test_redaction_rejects_invalid_metadata_without_echo(changes):
    with pytest.raises(ParseError, match="^redaction_failed$"):
        redact(raw(**changes), {"config.env", SECRET}, KEY, KEY_ID, "8.30.1")


def test_api_parser_rejects_plaintext_extra_fields_wrong_key_and_version():
    safe = json.loads(redact(raw(), {"config.env"}, KEY, KEY_ID, "8.30.1"))
    for field, value in [("secret", SECRET), ("Match", SECRET), ("end_line", 1000)]:
        changed = json.loads(json.dumps(safe))
        changed["findings"][0][field] = value
        with pytest.raises(ParseError):
            parse(
                json.dumps(changed).encode(),
                [{"path": "config.env", "bytes": 200}],
                "8.30.1",
                KEY_ID,
            )
    for version, key_id in [("8.1.0", KEY_ID), ("8.30.1", "ff" * 32)]:
        with pytest.raises(ParseError):
            parse(
                json.dumps(safe).encode(), [{"path": "config.env", "bytes": 200}], version, key_id
            )


def test_nested_archive_exposes_only_tracked_container_and_no_member_line():
    report = redact(
        raw(File="/input/code.zip!nested.zip!" + SECRET), {"code.zip"}, KEY, KEY_ID, "8.30.1"
    )
    assert SECRET.encode() not in report
    rows, coverage = parse(report, [{"path": "code.zip", "bytes": 128}], "8.30.1", KEY_ID)
    assert coverage == "complete"
    assert (rows[0]["path"], rows[0]["start_line"], rows[0]["end_line"]) == ("code.zip", None, None)
