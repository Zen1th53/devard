import hashlib
import json

import pytest

from scanners.adapters.severity import cvss_rating, osv_severity
from scanners.adapters.source_checks import report
from scanners.adapters.source_full import PROFILE_IDS, builtin_checks, parse


def test_cvss_versions_and_invalid_vectors():
    assert cvss_rating('CVSS_V3', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H') == (9.8, 'critical')
    assert cvss_rating('CVSS_V2', 'AV:N/AC:L/Au:N/C:P/I:P/A:P') == (7.5, 'high')
    assert cvss_rating('CVSS_V4', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H') == (10.0, 'critical')
    assert cvss_rating('CVSS_V3', '9.8') is None
    assert cvss_rating('CVSS_V3', 'CVSS:3.1/AV:N') is None
    assert cvss_rating('CVSS_V4', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H') is None


def test_osv_uses_vectors_and_explicit_labels_without_guessing():
    vector = {'type': 'CVSS_V3', 'score': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'}
    assert osv_severity({'severity': [vector]}) == 'critical'
    assert osv_severity({'database_specific': {'severity': 'MODERATE'}}) == 'medium'
    assert osv_severity({'details': 'critical RCE'}) == 'unknown'
    assert osv_severity({'severity': [{'type': 'CVSS_V3', 'score': 'invalid'}]}) == 'unknown'


def test_checkov_policy_is_explicit_and_preserves_upstream():
    rule = 'CKV_DOCKER_3'
    profile = {'id': PROFILE_IDS['checkov'], 'scanner_version': '3.2.531', 'parser_version': 'checkov-ci-v2'}
    rows = [['Dockerfile', rule, builtin_checks()[rule], hashlib.sha256(b'file').hexdigest(), 1, 1, 'unknown']]
    raw = json.loads(report('checkov', profile, rows, checked_files=['Dockerfile']))
    sources = {'Dockerfile': b'FROM scratch\n'}
    assert parse(raw, 'checkov', sources, profile)[0][0]['severity'] == 'unknown'
    profile['severity_policy'] = {'version': 'test-v1', 'rules': {rule: 'high'}}
    finding = parse(raw, 'checkov', sources, profile)[0][0]
    assert finding['severity'] == 'high'
    assert finding['original_severity'] == 'unknown'
    assert finding['metadata']['severity_source'] == 'ASOC policy test-v1'
    raw['rows'][0][-1] = 'critical'
    assert parse(raw, 'checkov', sources, profile)[0][0]['severity'] == 'critical'
    profile['severity_policy']['rules'][rule] = 'made-up'
    raw['rows'][0][-1] = 'unknown'
    with pytest.raises(ValueError):
        parse(raw, 'checkov', sources, profile)


@pytest.mark.parametrize("parser_version", ["checkov-ci-v2", "checkov-source-v2"])
def test_checkov_coverage_reflects_checked_files_not_launch_channel(parser_version):
    profile = {"id": PROFILE_IDS["checkov"], "scanner_version": "3.2.531",
               "parser_version": parser_version}
    raw = json.loads(report("checkov", profile, [], checked_files=["Dockerfile"]))
    assert parse(raw, "checkov", {"Dockerfile": b"FROM scratch\n"}, profile)[1] == "complete"
    assert parse(raw, "checkov", {"Dockerfile": b"FROM scratch\n", "infra.tf": b""}, profile)[1] == "partial"
