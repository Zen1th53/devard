import json
import subprocess

import pytest

from infra.ops.backup import client_args, db_args, run_client, target_database


def profile(tmp_path):
    ca = tmp_path / 'ca.pem'
    ca.write_text('operator supplied CA')
    return {'POSTGRES_HOST': 'recovery.internal', 'POSTGRES_PORT': '5432',
            'POSTGRES_USER': 'restore_operator', 'POSTGRES_PASSWORD': 'synthetic-test-secret',
            'PGSSLMODE': 'verify-full', 'PGSSLROOTCERT': str(ca)}


def save(tmp_path, value):
    path = tmp_path / 'target.json'
    path.write_text(json.dumps(value))
    path.chmod(0o600)
    return path


def test_explicit_recovery_uses_separate_credentials_without_mutating_source(tmp_path, monkeypatch):
    monkeypatch.setenv('POSTGRES_HOST', 'production.internal')
    monkeypatch.setenv('POSTGRES_PASSWORD', 'production-test-secret')
    target = target_database(save(tmp_path, profile(tmp_path)))
    assert db_args()['host'] == 'production.internal'
    restored = db_args('appsec_restore_acceptance', target)
    assert restored['host'] == 'recovery.internal'
    assert restored['sslmode'] == 'verify-full'
    assert restored['password'] == 'synthetic-test-secret'
    calls = []
    monkeypatch.setattr(subprocess, 'run', lambda command, **kw: calls.append((command, kw)) or subprocess.CompletedProcess(command, 0))
    command = client_args('pg_restore', 'appsec_restore_acceptance', '/tools', target)
    run_client(command, target)
    assert 'synthetic-test-secret' not in command
    assert calls[0][1]['env']['PGPASSWORD'] == 'synthetic-test-secret'
    assert calls[0][1]['env']['PGSSLROOTCERT'] == target['PGSSLROOTCERT']
    assert db_args()['password'] == 'production-test-secret'


@pytest.mark.parametrize('change', [
    {'PGSSLMODE': 'disable'}, {'POSTGRES_PORT': '0'}, {'POSTGRES_PORT': '65536'},
    {'POSTGRES_PASSWORD': ''}, {'POSTGRES_HOST': None}, {'unexpected': 'value'},
])
def test_recovery_config_rejects_unsafe_or_incomplete_values(tmp_path, change):
    with pytest.raises(ValueError):
        target_database(save(tmp_path, {**profile(tmp_path), **change}))


def test_recovery_config_must_be_private_and_ca_not_symlink(tmp_path):
    value = profile(tmp_path)
    p = save(tmp_path, value)
    p.chmod(0o644)
    with pytest.raises(ValueError):
        target_database(p)
    p.chmod(0o600)
    alias = tmp_path / 'alias.pem'
    alias.symlink_to(value['PGSSLROOTCERT'])
    with pytest.raises(ValueError):
        target_database(save(tmp_path, {**value, 'PGSSLROOTCERT': str(alias)}))
