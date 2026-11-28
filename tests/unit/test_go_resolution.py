import hashlib
import json

import pytest

from scanners.adapters.go_resolution import decode, validate
from scanners.adapters.source_checks import report
from scanners.adapters.source_full import PROFILE_IDS, parse

IMAGE = 'docker.io/library/golang@sha256:' + 'a' * 64
PROFILE = {'id': PROFILE_IDS['osv'], 'scanner_version': '2.3.3', 'parser_version': 'osv-ci-v2',
           'go_resolution': {'image': IMAGE, 'go_version': '1.27.4'}}


def test_native_selected_versions_and_replacements():
    raw = 'go1.27.4\n' + json.dumps({'Path': 'example.org/app', 'Main': True})
    raw += json.dumps({'Path': 'example.org/lib', 'Version': 'v1.0.0',
                       'Replace': {'Path': 'example.org/fork', 'Version': 'v1.2.3'}})
    assert decode(raw) == ('1.27.4', [{'name': 'example.org/fork', 'version': 'v1.2.3'}])
    with pytest.raises(ValueError):
        decode(raw + json.dumps({'Path': 'example.org/local', 'Replace': {'Path': '../local'}}))
    with pytest.raises(ValueError):
        decode(raw.replace('go1.27.4', 'devel go1.28'))


def test_resolution_bound_to_source_toolchain_and_real_modules():
    sources = {'go.mod': b'module example.org/app\ngo 1.20\n'}
    row = {'source_sha256': hashlib.sha256(sources['go.mod']).hexdigest(), 'image': IMAGE,
           'go_version': '1.27.4', 'modules': []}
    assert validate({'go.mod': row}, sources, PROFILE)['go.mod'] == {('stdlib', '1.27.4')}
    with pytest.raises(ValueError):
        validate({'go.mod': row}, {'go.mod': b'changed'}, PROFILE)
    with pytest.raises(ValueError):
        validate({'go.mod': row}, sources, {**PROFILE, 'go_resolution': {'image': IMAGE, 'go_version': '1.26.0'}})
    data = json.loads(report('osv', PROFILE, [['go.mod', 'CVE-2026-12345', 'stdlib', '1.27.4', 'high']], checked_files=['go.mod']))
    assert parse(data, 'osv', sources, PROFILE)[1] == 'partial'
    data.update(go_resolution={'go.mod': row}, go_resolution_failures={})
    assert parse(data, 'osv', sources, PROFILE)[1] == 'complete'
    data['rows'][0][3] = '1.20.99'
    with pytest.raises(ValueError, match='package_missing'):
        parse(data, 'osv', sources, PROFILE)
    data['rows'] = []
    data['go_resolution_failures'] = {'go.mod': 'offline'}
    with pytest.raises(ValueError, match='conflicting'):
        parse(data, 'osv', sources, PROFILE)
