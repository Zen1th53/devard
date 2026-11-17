import json
from datetime import datetime, timedelta, timezone

import pytest

from scanners.adapters.grype.parser import parse


def fixture():
    built = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    profile = {
        "scanner_version": "0.122.0",
        "database_schema": "v6.1.10",
        "database_built_at": built,
        "database_source": "https://example.test/pinned-db",
    }
    component = {
        "ref": "component-a",
        "name": "lodash",
        "version": "4.17.20",
        "purl": "pkg:npm/lodash@4.17.20",
    }
    report = {
        "descriptor": {
            "name": "grype",
            "version": "0.122.0",
            "db": {
                "status": {
                    "valid": True,
                    "schemaVersion": "v6.1.10",
                    "built": built,
                    "from": profile["database_source"],
                }
            },
        },
        "matches": [
            {
                "artifact": {
                    "id": "component-a",
                    "name": "lodash",
                    "version": "4.17.20",
                    "purl": component["purl"],
                },
                "vulnerability": {
                    "id": "GHSA-35jh-r3h4-6jhm",
                    "severity": "High",
                    "fix": {"versions": ["4.17.21"]},
                },
                "relatedVulnerabilities": [{"id": "CVE-2021-23337"}],
            }
        ],
    }
    return profile, [component], report


def test_actual_alias_mapping_and_package_identity_no_invented_source_lines():
    profile, components, report = fixture()
    rows, coverage = parse(json.dumps(report).encode(), components, profile)
    assert coverage == "complete"
    assert rows[0]["rule_id"] == "CVE-2021-23337"
    assert rows[0]["start_line"] is None
    assert rows[0]["metadata"]["fixed_versions"] == ["4.17.21"]
    assert rows[0]["metadata"]["dependency_type"] == "unknown"


@pytest.mark.parametrize(
    "case", ["old_database", "changed_database", "wrong_component", "wrong_severity"]
)
def test_invalid_or_stale_report_cannot_be_clean(case):
    profile, components, report = fixture()
    if case == "old_database":
        old = (datetime.now(timezone.utc) - timedelta(days=4)).isoformat()
        profile["database_built_at"] = report["descriptor"]["db"]["status"]["built"] = old
    if case == "changed_database":
        report["descriptor"]["db"]["status"]["schemaVersion"] = "other"
    if case == "wrong_component":
        report["matches"][0]["artifact"]["version"] = "4.0.0"
    if case == "wrong_severity":
        report["matches"][0]["vulnerability"]["severity"] = "invented"
    with pytest.raises(ValueError):
        parse(json.dumps(report).encode(), components, profile)
