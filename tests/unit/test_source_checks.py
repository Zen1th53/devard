import json

import pytest

from scanners.adapters.source_checks import parse_report, report, rows_from_engine
from scanners.adapters.source_runtime import collect, stage_inputs


def test_osv_filters_requirements_without_passing_project_options(tmp_path):
    (tmp_path / "input").mkdir()
    (tmp_path / "input/requirements.txt").write_text(
        "--index-url https://registry.invalid\nLib_A==1.1 # pin\n-e .\nother>=2\n"
    )
    assert stage_inputs("osv", tmp_path, [{"path": "requirements.txt", "bytes": 72}])
    assert (tmp_path / "selected/requirements.txt").read_text() == "lib-a==1.1\n"
    assert list((tmp_path / "selected").iterdir()) == [tmp_path / "selected/requirements.txt"]


def test_osv_aliases_and_snapshot_binding():
    profile = {"scanner_version": "2.3.3", "database_sha256": "a" * 64}
    entry = {
        "source": {"path": "/input/requirements.txt", "type": "lockfile"},
        "packages": [
            {
                "package": {"name": "lib-a", "version": "1.1", "ecosystem": "PyPI"},
                "vulnerabilities": [
                    {"id": "CVE-2025-12345"},
                    {
                        "id": "PYSEC-2025-1",
                        "aliases": ["CVE-2025-12345"],
                        "database_specific": {"severity": "HIGH"},
                    },
                ],
            }
        ],
    }
    raw = collect(
        {"scanner": "osv", "profile": profile}, json.dumps({"results": [entry]}).encode(), 1
    )
    source = {"requirements.txt": b"# pins\nLib_A==1.1\n"}
    rows, coverage = parse_report(raw, "osv", source, profile)
    assert coverage == "partial" and len(rows) == 1 and rows[0]["severity"] == "high"
    assert rows[0]["start_line"] == 2
    for changed in [("requirements.txt", b"lib-a==2"), ("requirements-dev.txt", b"lib-a==1.1")]:
        with pytest.raises(ValueError):
            parse_report(raw, "osv", dict([changed]), profile)
    with pytest.raises(ValueError):
        parse_report(raw, "osv", source, {**profile, "database_sha256": "b" * 64})
    with pytest.raises(ValueError):
        rows_from_engine("osv", {"results": []}, "2.3.3", 1)


def test_checkov_metadata_only_and_coordinates():
    profile = {"scanner_version": "3.2.531"}
    check = {
        "check_id": "CKV_DOCKER_7",
        "file_abs_path": "/input/Dockerfile",
        "file_line_range": [1, 1],
        "code_block": ["sensitive"],
    }
    doc = {
        "check_type": "dockerfile",
        "summary": {
            "checkov_version": "3.2.531",
            "resource_count": 1,
            "parsing_errors": 0,
            "failed": 1,
        },
        "results": {"failed_checks": [check]},
    }
    safe = collect({"scanner": "checkov", "profile": profile}, json.dumps(doc).encode(), 1)
    assert b"sensitive" not in safe
    rows, coverage = parse_report(safe, "checkov", {"Dockerfile": b"FROM base:latest\n"}, profile)
    assert coverage == "partial" and rows[0]["severity"] == "unknown"
    for change in [{"file_abs_path": "/etc/hosts"}, {"check_id": "unreviewed"}]:
        with pytest.raises(ValueError):
            rows_from_engine(
                "checkov",
                {**doc, "results": {"failed_checks": [{**check, **change}]}},
                "3.2.531",
                1,
            )
    bad = report("checkov", profile, [["CKV_DOCKER_7", 2, 9]])
    with pytest.raises(ValueError):
        parse_report(bad, "checkov", {"Dockerfile": b"FROM base"}, profile)
    assert parse_report(report("checkov", profile, []), "checkov", {}, profile) == (
        [],
        "unsupported",
    )


def test_checkov_terraform_snapshot_resource_and_scope(tmp_path):
    from scanners.adapters.source_checks import selected_paths

    content = b'resource "aws_db_instance" "test" {\n publicly_accessible = true\n}\n'
    source = {"infra/db.tf": content}
    profile = {"scanner_version": "3.2.531"}
    good = ["CKV_AWS_17", "infra/db.tf", "aws_db_instance.test", 1, 3]
    parsed, coverage = parse_report(report("checkov", profile, [good]), "checkov", source, profile)
    assert coverage == "partial" and parsed[0]["metadata"]["resource"] == "aws_db_instance.test"
    for row in [
        ["CKV_AWS_17", "../outside.tf", "aws_db_instance.test", 1, 3],
        ["CKV_AWS_17", "infra/db.tf", "external value", 1, 3],
        ["CKV_DOCKER_3", "infra/db.tf", "Dockerfile", 1, 3],
    ]:
        with pytest.raises(ValueError):
            parse_report(report("checkov", profile, [row]), "checkov", source, profile)
    assert selected_paths(
        "checkov",
        [
            {"path": "ignore/.checkov.yaml", "bytes": 123},
            {"path": "test.py", "bytes": 5},
            {"path": "infra/db.tf", "bytes": len(content)},
            {"path": "nested/Dockerfile", "bytes": 5},
        ],
    ) == ["infra/db.tf", "nested/Dockerfile"]
    with pytest.raises(ValueError):
        selected_paths("checkov", [{"path": "infra/db.tf", "bytes": 65 * 1024 * 1024}])


def test_ci_osv_marks_only_fully_pinned_manifests_complete():
    profile = {"scanner_version": "2.3.3", "parser_version": "osv-ci-v1"}
    raw = report("osv", profile, [])
    pinned = b"# approved packages\nflask==3.1.1\n"
    assert parse_report(raw, "osv", {"requirements.txt": pinned}, profile)[1] == "complete"
    mixed = pinned + b"-r extra.txt\n"
    assert parse_report(raw, "osv", {"requirements.txt": mixed}, profile)[1] == "partial"


def test_ci_checkov_requires_checked_files_and_no_suppressed_checks():
    profile = {"scanner_version": "3.2.531", "parser_version": "checkov-ci-v1"}
    job = {"scanner": "checkov", "profile": profile}
    sources = {"Dockerfile": b"FROM app:1.0\n"}
    doc = {
        "check_type": "dockerfile",
        "summary": {
            "checkov_version": "3.2.531",
            "parsing_errors": 0,
            "failed": 0,
            "passed": 1,
            "skipped": 0,
        },
        "results": {
            "failed_checks": [],
            "skipped_checks": [],
            "passed_checks": [{"file_abs_path": "/input/Dockerfile"}],
        },
    }

    def coverage():
        return parse_report(collect(job, json.dumps(doc).encode(), 0), "checkov", sources, profile)[
            1
        ]

    assert coverage() == "complete"
    sources["ignored/Dockerfile"] = b"FROM app:2.0\n"
    assert coverage() == "partial"
    del sources["ignored/Dockerfile"]
    doc["summary"]["skipped"] = 1
    assert coverage() == "partial"


@pytest.mark.parametrize("parser_version", ["osv-ci-v2", "osv-source-v2"])
def test_nested_osv_lockfiles_checked_against_own_ecosystem_and_scope(parser_version):
    from scanners.adapters.source_full import PROFILE_IDS

    profile = {"id": PROFILE_IDS["osv"], "scanner_version": "2.3.3", "parser_version": parser_version}
    path = "frontend/package-lock.json"
    native = {
        "results": [
            {
                "source": {"path": "/input/" + path, "type": "lockfile"},
                "packages": [
                    {
                        "package": {"ecosystem": "npm", "name": "@org/lib", "version": "1.0.0"},
                        "vulnerabilities": [{"id": "GHSA-aaaa-bbbb-cccc"}],
                    }
                ],
            }
        ]
    }
    job = {"scanner": "osv", "profile": profile}
    raw = collect(job, json.dumps(native).encode(), 1)
    sources = {path: b'{"packages":{"node_modules/@org/lib":{"version":"1.0.0"}}}'}
    records, coverage = parse_report(raw, "osv", sources, profile)
    assert coverage == "complete" and records[0]["metadata"]["ecosystem"] == "npm"
    assert (
        parse_report(raw, "osv", {**sources, "other/Cargo.lock": b"version = 3"}, profile)[1]
        == "partial"
    )
    with pytest.raises(ValueError):
        parse_report(raw, "osv", {path: b'{"packages":{}}'}, profile)
    degraded = collect(job, json.dumps(native).encode(), 1, b"Skipped invalid advisory")
    assert parse_report(degraded, "osv", sources, profile)[1] == "partial"
    native["results"][0]["packages"][0]["package"]["ecosystem"] = "PyPI"
    with pytest.raises(ValueError):
        collect(job, json.dumps(native).encode(), 1)


def test_osv_advisory_metadata_is_bound_to_exact_package_and_old_reports_still_parse():
    import json

    from scanners.adapters.source_checks import report
    from scanners.adapters.source_full import advisory_details, collect, parse

    profile = {
        "scanner_version": "2.3.3",
        "database_sha256": "a" * 64,
        "parser_version": "osv-ci-v2",
    }
    native = {
        "results": [
            {
                "source": {"path": "/input/requirements.txt"},
                "packages": [
                    {
                        "package": {"name": "requests", "version": "2.19.0", "ecosystem": "PyPI"},
                        "vulnerabilities": [
                            {
                                "id": "GHSA-test-1234-5678",
                                "aliases": ["CVE-2018-18074"],
                                "summary": "Request header handling",
                                "details": "Public advisory description.",
                                "affected": [
                                    {
                                        "package": {"name": "requests", "ecosystem": "PyPI"},
                                        "ranges": [
                                            {"events": [{"introduced": "0"}, {"fixed": "2.20.0"}]}
                                        ],
                                    }
                                ],
                                "severity": [
                                    {
                                        "type": "CVSS_V3",
                                        "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        ]
    }
    rows, checked = collect("osv", native, "2.3.3", 1)
    sources = {"requirements.txt": b"requests==2.19.0\n"}
    legacy = json.loads(report("osv", profile, rows, checked_files=checked))
    assert parse(legacy, "osv", sources, profile)[0][0]["metadata"]["package_name"] == "requests"
    expanded = json.loads(
        report("osv", profile, rows, checked_files=checked, advisories=advisory_details(native))
    )
    parsed, _ = parse(expanded, "osv", sources, profile)
    assert parsed[0]["metadata"]["fixed_versions"] == ["2.20.0"]
    assert parsed[0]["metadata"]["description"] == "Public advisory description."
    expanded["advisories"][0]["package_version"] = "0.0.0"
    with pytest.raises(ValueError, match="unbound_advisory"):
        parse(expanded, "osv", sources, profile)


def test_osv_empty_inventory_requires_explicit_per_file_evidence():
    profile = {
        "id": "osv-offline-lockfiles-v2",
        "scanner_version": "2.3.3",
        "database_sha256": "a" * 64,
    }
    job = {"scanner": "osv", "profile": profile}
    diagnostics = (
        b"Scanned /input/package-lock.json file and found 0 packages\n"
        b"No package sources found, --help for usage information.\n"
    )
    data = json.loads(collect(job, b"", 128, diagnostics))
    assert data["rows"] == []
    assert data["checked_files"] == ["package-lock.json"]
    for raw, log in (
        (b"", b""),
        (b"", b"No package sources found, --help for usage information.\n"),
        (b"{}", diagnostics),
        (b"", diagnostics + b"Failed to parse lockfile\n"),
    ):
        with pytest.raises(ValueError, match="unverified_empty_inventory"):
            collect(job, raw, 128, log)
