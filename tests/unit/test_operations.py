import copy
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from infra.ops.backup import SAFE_BUCKET, SAFE_DB, checked_manifest
from infra.ops.common import private_json, write_private
from infra.ops.metrics import prometheus
from infra.ops.preflight import caddy, stable_https, validate


@pytest.fixture
def deployment(tmp_path):
    def secret(name, value):
        path = tmp_path / name
        path.write_text(value)
        path.chmod(0o600)
        return str(path)

    ca = tmp_path / "root-ca.pem"
    ca.write_text("public CA fixture")
    source = secret(
        "source.json",
        json.dumps(
            {"instances": {"corp": {"url": "https://gitlab.corp.example"}}, "credentials": {}}
        ),
    )
    merge = secret("merge.json", json.dumps({"merge_credentials": {}}))
    profiles = {}
    for scanner in ["semgrep", "gitleaks", "syft", "grype"]:
        path = tmp_path / (scanner + ".json")
        path.write_text(
            json.dumps(
                {
                    "image": "scanner/" + scanner + "@sha256:" + "a" * 64,
                    "license_reviewed": True,
                    "scanner_version": "1.0",
                    "rules_sha256": "b" * 64,
                    "database_built_at": datetime.now(timezone.utc).isoformat(),
                    "database_sha256": "c" * 64,
                }
            )
        )
        profiles[scanner] = str(path)
    return {
        "public_origin": "https://appsec.corp.example",
        "secret_key_file": secret("django.key", "django-fixture-key-0123456789" * 3),
        "fingerprint_key_file": secret("fingerprint.key", "fingerprint-fixture-key-9876543210" * 3),
        "oidc": {
            "issuer": "https://sso.corp.example/realms/appsec",
            "client_id": "appsec",
            "client_secret_file": secret("oidc.key", "oidc-secret"),
        },
        "postgres": {
            "host": "postgres.corp.example",
            "port": 5432,
            "database": "appsec",
            "user": "appsec",
            "password_file": secret("pg.key", "pg-secret"),
            "sslmode": "verify-full",
            "root_ca_file": str(ca),
        },
        "s3": {
            "endpoint": "https://s3.corp.example",
            "bucket": "appsec-artifacts",
            "access_key_file": secret("access.key", "access-key"),
            "secret_key_file": secret("s3.key", "s3-secret" * 4),
        },
        "gitlab": {
            "origin": "https://gitlab.corp.example",
            "source_config_file": source,
            "merge_config_file": merge,
        },
        "temporal_address": "temporal.corp.example:7233",
        "temporal_namespace": "appsec-production",
        "scanner_profiles": profiles,
        "secure_cookies": True,
        "runner_allow_legacy_bootstrap": False,
    }


def test_deployment_materializes_tls_and_private_secret_refs_without_publishing(
    deployment, tmp_path
):
    env = validate(deployment)
    assert (
        env["APPSEC_OIDC_CALLBACK_URL"] == "https://appsec.corp.example/api/v1/auth/oidc/callback"
    )
    assert env["PGSSLMODE"] == "verify-full" and env["APPSEC_RUNNER_ALLOW_LEGACY_BOOTSTRAP"] == "0"
    assert (
        env["APPSEC_TRUST_PROXY"] == "1"
        and env["APPSEC_CSRF_TRUSTED_ORIGINS"] == "https://appsec.corp.example"
    )
    path = tmp_path / "runtime.json"
    write_private(path, env)
    assert path.stat().st_mode & 0o777 == 0o600 and private_json(path) == env
    ingress = caddy(deployment, Path("/opt/appsec/dist"))
    assert "header_up X-Forwarded-Proto https" in ingress and "127.0.0.1:8000" in ingress
    assert "frame-ancestors 'none'" in ingress and "X-Content-Type-Options nosniff" in ingress


@pytest.mark.parametrize(
    "bad",
    [
        "http://appsec.corp.example",
        "https://127.0.0.1",
        "https://localhost",
        "https://appsec.local",
        "https://user:secret@appsec.corp.example",
        "https://appsec.corp.example?token=secret",
        "https://appsec.corp.example:99999",
        "https://bad_name.corp.example",
        "https://appsec.corp.example\nother",
        "https://appsec.corp.example./",
    ],
)
def test_production_urls_reject_loopback_http_and_embedded_secrets(bad):
    with pytest.raises(ValueError):
        stable_https(bad, origin=True)


def test_deployment_rejects_legacy_insecure_cookie_and_open_secret_permissions(deployment):
    for field, value in [("runner_allow_legacy_bootstrap", True), ("secure_cookies", False)]:
        invalid = copy.deepcopy(deployment)
        invalid[field] = value
        with pytest.raises(ValueError):
            validate(invalid)
    invalid = copy.deepcopy(deployment)
    invalid["postgres"]["sslmode"] = "require"
    with pytest.raises(ValueError, match="verify-full"):
        validate(invalid)
    Path(deployment["oidc"]["client_secret_file"]).chmod(0o644)
    with pytest.raises(ValueError, match="private"):
        validate(deployment)


def test_backup_manifest_integrity_and_restore_targets_are_bounded(tmp_path):
    dump = tmp_path / "database.dump"
    dump.write_bytes(b"fake dump; validation only")
    key = "snapshots/" + "a" * 32 + ".zip"
    obj = tmp_path / "objects" / key
    obj.parent.mkdir(parents=True)
    obj.write_bytes(b"fixture bytes")
    manifest = {
        "format": "appsec-backup-v1",
        "database_sha256": hashlib.sha256(dump.read_bytes()).hexdigest(),
        "objects": {
            key: {
                "sha256": hashlib.sha256(obj.read_bytes()).hexdigest(),
                "bytes": obj.stat().st_size,
            }
        },
    }
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    assert checked_manifest(tmp_path) == manifest
    obj.write_bytes(b"corrupted")
    with pytest.raises(ValueError, match="integrity"):
        checked_manifest(tmp_path)
    assert SAFE_DB.fullmatch("appsec_restore_drill_123") and SAFE_BUCKET.fullmatch(
        "appsec-restore-drill-123"
    )
    assert not SAFE_DB.fullmatch("appsec") and not SAFE_BUCKET.fullmatch("appsec-artifacts")
    manifest["objects"] = {"../../outside": {"sha256": "a" * 64, "bytes": 1}}
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="artifact key"):
        checked_manifest(tmp_path)


def test_metrics_are_aggregate_without_source_or_identity_labels():
    value = {
        "gauges": {"appsec_queued_jobs": 2},
        "dependencies": {"postgres": True, "artifact_store": False},
    }
    text = prometheus(value)
    assert "appsec_queued_jobs 2" in text
    assert 'appsec_dependency_reachable{dependency="artifact_store"} 0' in text
    assert "project_id" not in text and "token" not in text and "source" not in text


def test_deployment_scopes_optional_trivy_and_jira(deployment, tmp_path):
    project = "86adfa9b-85ff-4133-9d9d-3395c15e267e"
    deployment["trivy_project_ids"] = [project]
    with pytest.raises(ValueError, match="Trivy"):
        validate(deployment)
    data = json.loads(Path(deployment["scanner_profiles"]["grype"]).read_text())
    data.update(
        database_schema="2", database_source="ghcr.io/aquasecurity/trivy-db@sha256:" + "d" * 64
    )
    profile = tmp_path / "trivy.json"
    profile.write_text(json.dumps(data))
    deployment["scanner_profiles"]["trivy"] = str(profile)
    jira = tmp_path / "jira.json"
    write_private(jira, {"projects": {}})
    sonar = tmp_path / "sonar.json"
    write_private(sonar, {"projects": {}})
    deployment["service_secret_files"] = {"jira_config": str(jira), "sonar_config": str(sonar)}
    env = validate(deployment)
    assert env["APPSEC_TRIVY_PROJECT_IDS"] == project
    assert env["APPSEC_TRIVY_PROFILE"] == str(profile)
    assert env["APPSEC_JIRA_CONFIG"] == str(jira)
    assert env["APPSEC_SONAR_CONFIG"] == str(sonar)
    deployment["trivy_project_ids"] = []
    with pytest.raises(ValueError, match="Trivy"):
        validate(deployment)


def test_private_config_rejects_special_file_without_blocking(tmp_path):
    import os

    path = tmp_path / "pipe"
    os.mkfifo(path, 0o600)
    with pytest.raises(ValueError, match="regular file"):
        private_json(path)
