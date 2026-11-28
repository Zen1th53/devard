# ruff: noqa: F811
import os
import subprocess
import sys
from pathlib import Path

import pytest

from infra.ops.preflight import validate
from infra.ops.runtime_policy import validate_runtime
from tests.unit.test_operations import deployment  # noqa: F401


def test_production_django_deployment_checks(deployment):
    env = validate(deployment)
    validate_runtime(env)
    result = subprocess.run(
        [sys.executable, 'apps/api/manage.py', 'check', '--deploy', '--fail-level', 'ERROR'],
        env={**os.environ, **env}, capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize('key,value', [
    ('APPSEC_SECRET_KEY', 'local-demo-only-never-use-in-production'),
    ('APPSEC_ALLOWED_HOSTS', '*'), ('APPSEC_SECURE_COOKIES', '0'),
    ('APPSEC_OIDC_LOCAL_HTTP', '1'), ('APPSEC_GITLAB_LOCAL_HTTP', '1'),
    ('APPSEC_AUTH_MODE', 'disabled'), ('PGSSLMODE', 'require'),
    ('APPSEC_RUNNER_ALLOW_LEGACY_BOOTSTRAP', '1'),
    ('APPSEC_OIDC_CALLBACK_URL', 'https://other.example/callback'),
    ('APPSEC_TEMPORAL_NAMESPACE', 'default'),
])
def test_production_rejects_development_escape_hatches(deployment, key, value):
    env = validate(deployment)
    env[key] = value
    with pytest.raises(ValueError):
        validate_runtime(env)


def test_source_profiles_survive_production_materialization(deployment, tmp_path):
    for scanner in ('osv', 'checkov'):
        path = tmp_path / (scanner + '.json')
        path.write_text(Path(deployment['scanner_profiles']['semgrep']).read_text())
        deployment['scanner_profiles'][scanner] = str(path)
    deployment['source_check_project_ids'] = ['729614da-885a-44ee-a83a-fe38af20b76f']
    deployment['codeql_ci_projects'] = ['all-private']
    env = validate(deployment)
    assert env['APPSEC_OSV_PROFILE'].endswith('osv.json')
    assert env['APPSEC_CHECKOV_PROFILE'].endswith('checkov.json')
    assert env['APPSEC_CODEQL_CI_PROJECTS'] == 'all-private'
    del deployment['scanner_profiles']['checkov']
    with pytest.raises(ValueError):
        validate(deployment)


def test_production_password_mode_without_sso(deployment):
    env = validate(deployment)
    env["APPSEC_AUTH_MODE"] = "local"
    for key in ("APPSEC_OIDC_ISSUER", "APPSEC_OIDC_CLIENT_ID", "APPSEC_OIDC_CLIENT_SECRET"):
        env[key] = ""
    validate_runtime(env)


def test_production_password_mode_with_optional_sso(deployment):
    env = validate(deployment)
    env["APPSEC_AUTH_MODE"] = "local"
    validate_runtime(env)


def test_operations_manifest_defaults_to_passwords_without_sso(deployment):
    deployment.pop("oidc")
    env = validate(deployment)
    assert env["APPSEC_AUTH_MODE"] == "local"
    assert env["APPSEC_OIDC_ISSUER"] == ""
    validate_runtime(env)
