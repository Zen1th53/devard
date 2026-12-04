"""Consistent PostgreSQL + immutable object backup and isolated restore drill.

Secrets are referenced by protected-file metadata, not copied into this backup.
Restore the matching secret-store snapshot separately before any real cutover.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import psycopg
from psycopg import sql

from infra.ops.common import ROOT, load_env, private_json, write_private

SAFE_DB = re.compile(r"^appsec_restore_[a-z0-9_]{1,40}$")
SAFE_BUCKET = re.compile(r"^appsec-restore-[a-z0-9-]{1,40}$")
SECRET_FILES = {
    "source_credentials": ("APPSEC_GITLAB_CONFIG", ".local/gitlab.json"),
    "release_credentials": ("APPSEC_GITLAB_RELEASE_CONFIG", ".local/gitlab-release.json"),
    "merge_credentials": ("APPSEC_GITLAB_MERGE_CONFIG", ".local/gitlab-merge.json"),
    "runner_credentials": (None, ".local/runner-identities.json"),
    "dast_operator_bindings": ("APPSEC_DAST_CONFIG", ".local/dast.json"),
    "dast_runner_credentials": (None, ".local/dast-runner-identity.json"),
    "dast_fixture_auth": (None, ".local/dast-fixture-token"),
    "sonar_credentials": ("APPSEC_SONAR_CONFIG", ".local/sonar.json"),
    "jira_credentials": ("APPSEC_JIRA_CONFIG", ".local/jira.json"),
    "issue_tracker_credentials": ("APPSEC_TRACKER_CONFIG", ".local/gitlab-tracker.json"),
    "trivy_runner_credentials": (None, ".local/trivy-runner-identity.json"),
    "trivy_runner_environment": (None, ".local/trivy-runner-env.json"),
}


def db_args(name=None, target=None):
    env = os.environ if target is None else target
    values = {
        "dbname": name or env.get("POSTGRES_DB", "appsec"),
        "user": env.get("POSTGRES_USER", "appsec"),
        "password": env.get("POSTGRES_PASSWORD", "local-demo-only"),
        "host": env.get("POSTGRES_HOST", "127.0.0.1"),
        "port": env.get("POSTGRES_PORT", "5432"),
    }

    if target is not None:
        values.update(sslmode="verify-full", sslrootcert=target["PGSSLROOTCERT"])
    return values


def client_args(binary, dbname, tools, target=None):
    values = db_args(dbname, target)
    return [
        str(Path(tools) / binary),
        "--host",
        values["host"],
        "--port",
        str(values["port"]),
        "--username",
        values["user"],
        "--dbname",
        values["dbname"],
    ]


def run_client(command, target=None):
    env = {**os.environ, "PGPASSWORD": db_args(target=target)["password"]}
    if target is not None:
        env.update(PGSSLMODE="verify-full", PGSSLROOTCERT=target["PGSSLROOTCERT"])
    result = subprocess.run(command, env=env, capture_output=True)
    if result.returncode:
        raise RuntimeError("PostgreSQL backup/restore client failed; source data was not printed")


def sha_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as source:
        while chunk := source.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def secret_metadata(env_file):
    candidates = {"control_plane_environment": Path(env_file)}
    for name, (setting, default) in SECRET_FILES.items():
        candidates[name] = (
            Path(os.environ.get(setting, str(ROOT / default))) if setting else ROOT / default
        )
    return {
        name: {"sha256": sha_file(path), "bytes": path.stat().st_size}
        for name, path in candidates.items()
        if path.exists()
    }


def setup(env_file):
    load_env(env_file)
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    sys.path.insert(0, str(ROOT / "apps/api"))
    import django

    django.setup()
    from core.storage import store

    return store()


def table_counts(connection):
    names = [
        r[0]
        for r in connection.execute(
            "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename"
        )
    ]
    return {
        name: connection.execute(
            sql.SQL("SELECT COUNT(*) FROM {}").format(sql.Identifier(name))
        ).fetchone()[0]
        for name in names
    }


def references(connection):
    rows = connection.execute(
        "SELECT object_key, archive_sha256 FROM core_sourcesnapshot UNION SELECT object_key, sha256 FROM core_artifact ORDER BY 1"
    ).fetchall()
    result = {}
    from core.storage import validate_key

    for key, digest in rows:
        validate_key(key)
        if key in result and result[key] != digest:
            raise ValueError("Conflicting immutable object identity")
        result[key] = digest
    return result


def copy_checked(source, target, expected, limit=250 * 1024**2):
    size = 0
    digest = hashlib.sha256()
    with source, target.open("xb") as output:
        while chunk := source.read(65536):
            size += len(chunk)
            if size > limit:
                raise ValueError("Backup object size limit")
            output.write(chunk)
            digest.update(chunk)
    target.chmod(0o600)
    if digest.hexdigest() != expected:
        raise ValueError("Backup object checksum mismatch")
    return size


def create(env_file, output, tools):
    storage = setup(env_file)
    output = Path(output)
    if output.exists():
        raise ValueError("Backup destination must not exist")
    output.mkdir(parents=True, mode=0o700)
    secrets_before = secret_metadata(env_file)
    with psycopg.connect(**db_args()) as connection:
        connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        snapshot, snapshot_at = connection.execute(
            "SELECT pg_export_snapshot(), transaction_timestamp()"
        ).fetchone()
        counts = table_counts(connection)
        objects = references(connection)
        command = client_args("pg_dump", db_args()["dbname"], tools) + [
            "--format=custom",
            "--compress=0",
            "--no-owner",
            "--no-acl",
            "--snapshot",
            snapshot,
            "--file",
            str(output / "database.dump"),
        ]
        run_client(command)
        (output / "database.dump").chmod(0o600)
        sizes = {}
        for key, digest in objects.items():
            destination = output / "objects" / key
            destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            sizes[key] = copy_checked(storage.open(key, 250 * 1024**2), destination, digest)
    if secret_metadata(env_file) != secrets_before:
        raise ValueError(
            "Protected configuration changed during backup; retry at a stable configuration revision"
        )
    manifest = {
        "format": "appsec-backup-v1",
        "id": str(uuid.uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "database_snapshot_at": snapshot_at.isoformat(),
        "database_sha256": sha_file(output / "database.dump"),
        "table_counts": counts,
        "objects": {
            key: {"sha256": digest, "bytes": sizes[key]} for key, digest in objects.items()
        },
        "secrets_metadata": secrets_before,
    }
    write_private(output / "manifest.json", manifest)
    print(
        f"Consistent backup complete: {len(counts)} tables, {len(objects)} verified immutable objects; secrets metadata only."
    )
    return manifest


def checked_manifest(backup):
    backup = Path(backup)
    if backup.is_symlink():
        raise ValueError("Backup directory must not be a symlink")
    for name in ["manifest.json", "database.dump"]:
        if (backup / name).is_symlink():
            raise ValueError("Backup files must not be symlinks")
    manifest = json.loads((backup / "manifest.json").read_text())
    if (
        manifest.get("format") != "appsec-backup-v1"
        or sha_file(backup / "database.dump") != manifest["database_sha256"]
    ):
        raise ValueError("Backup manifest/database integrity invalid")
    from core.storage import validate_key

    for key, value in manifest["objects"].items():
        validate_key(key)
        path = backup / "objects" / key
        if not path.resolve().is_relative_to(backup.resolve()) or any(
            parent.is_symlink() for parent in [backup / "objects", path.parent]
        ):
            raise ValueError("Backup object paths must remain inside the backup")
        if (
            path.is_symlink()
            or path.stat().st_size != value["bytes"]
            or sha_file(path) != value["sha256"]
        ):
            raise ValueError("Backup object integrity invalid")
    return manifest


def target_client(path):
    from urllib.parse import urlsplit

    import boto3
    from botocore.config import Config

    value = private_json(path)
    endpoint = value["APPSEC_S3_ENDPOINT"]
    parsed = urlsplit(endpoint)
    if parsed.scheme != "https" and not (
        value.get("APPSEC_S3_LOCAL_HTTP") == "1"
        and parsed.scheme == "http"
        and parsed.hostname in {"127.0.0.1", "localhost"}
    ):
        raise ValueError("Isolated S3 endpoint requires TLS or explicit local loopback")
    if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path:
        raise ValueError("Invalid isolated S3 origin")
    return boto3.client(
        "s3",
        endpoint_url=endpoint,
        aws_access_key_id=value["APPSEC_S3_ACCESS_KEY"],
        aws_secret_access_key=value["APPSEC_S3_SECRET_KEY"],
        region_name="us-east-1",
        config=Config(
            signature_version="s3v4",
            s3={"addressing_style": "path"},
            connect_timeout=3,
            read_timeout=30,
            retries={"max_attempts": 2},
            request_checksum_calculation="when_required",
            response_checksum_validation="when_required",
        ),
    )


def target_database(path):
    """Explicit operator recovery credentials; never elevate the application role."""
    value = private_json(path)
    required = {
        "POSTGRES_HOST", "POSTGRES_PORT", "POSTGRES_USER",
        "POSTGRES_PASSWORD", "PGSSLMODE", "PGSSLROOTCERT",
    }
    if set(value) != required or any(
        not isinstance(v, str) or not v or "\x00" in v for v in value.values()
    ):
        raise ValueError("A complete isolated PostgreSQL recovery configuration is required")
    if value["PGSSLMODE"] != "verify-full":
        raise ValueError("Recovery PostgreSQL requires verify-full TLS")
    if not value["POSTGRES_PORT"].isdigit() or not 1 <= int(value["POSTGRES_PORT"]) <= 65535:
        raise ValueError("Invalid recovery PostgreSQL port")
    ca = Path(value["PGSSLROOTCERT"])
    if not ca.is_file() or ca.is_symlink():
        raise ValueError("Recovery PostgreSQL requires a regular CA file")
    return value


def restore(
    env_file,
    backup,
    tools,
    target_db,
    target_bucket,
    cleanup=False,
    target_s3_env=None,
    quarantine_activation=False,
    target_db_env=None,
):
    storage = setup(env_file)
    recovery = target_database(target_db_env) if target_db_env else None
    if (
        not SAFE_DB.fullmatch(target_db)
        or target_db == db_args()["dbname"]
        or not SAFE_BUCKET.fullmatch(target_bucket)
    ):
        raise ValueError(
            "Restore requires isolated appsec_restore_* database and appsec-restore-* bucket"
        )
    if not hasattr(storage, "client") or target_bucket == storage.bucket:
        raise ValueError("An independent S3 restore bucket is required")
    backup = Path(backup)
    manifest = checked_manifest(backup)
    if manifest["secrets_metadata"] != secret_metadata(env_file):
        raise ValueError("Matching protected configuration/secret-store snapshot is required")
    client = target_client(target_s3_env) if target_s3_env else storage.client
    from botocore.exceptions import ClientError

    try:
        client.head_bucket(Bucket=target_bucket)
    except ClientError as exc:
        if str(exc.response["Error"]["Code"]) not in {"404", "NoSuchBucket"}:
            raise
    else:
        raise ValueError("Restore bucket must not already exist")
    with psycopg.connect(**db_args("postgres", recovery), autocommit=True) as control:
        if control.execute("SELECT 1 FROM pg_database WHERE datname=%s", (target_db,)).fetchone():
            raise ValueError("Restore database must not already exist")
        control.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(target_db)))
    write_private(
        backup / "restore-attempt.json",
        {
            "target_db": target_db,
            "target_bucket": target_bucket,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "separate_s3_endpoint": bool(target_s3_env),
            "explicit_recovery_database": bool(target_db_env),
        },
    )
    client.create_bucket(Bucket=target_bucket)
    run_client(
        client_args("pg_restore", target_db, tools, recovery)
        + ["--exit-on-error", "--no-owner", "--no-acl", str(backup / "database.dump")],
        target=recovery,
    )
    for key, value in manifest["objects"].items():
        with (backup / "objects" / key).open("rb") as source:
            client.put_object(
                Bucket=target_bucket,
                Key=key,
                Body=source,
                ContentLength=value["bytes"],
                Metadata={"sha256": value["sha256"]},
                IfNoneMatch="*",
            )
    with psycopg.connect(**db_args(target_db, recovery)) as connection:
        if table_counts(connection) != manifest["table_counts"]:
            raise ValueError("Restored table counts differ")
        if references(connection) != {
            key: value["sha256"] for key, value in manifest["objects"].items()
        }:
            raise ValueError("Restored object references differ")
        from core.gates import verdict

        replays = 0
        for status, reasons, expires, inputs, policy in connection.execute(
            "SELECT g.status,g.reasons,g.expires_at,g.inputs,p.document FROM core_gateevaluation g JOIN core_policyversion p ON p.id=g.policy_id"
        ):
            if verdict(inputs, policy) != (status, reasons, expires):
                raise ValueError("Restored immutable gate replay differs")
            replays += 1
    for key, value in manifest["objects"].items():
        response = client.get_object(Bucket=target_bucket, Key=key)
        digest = hashlib.sha256()
        size = 0
        with response["Body"] as source:
            while chunk := source.read(65536):
                digest.update(chunk)
                size += len(chunk)
        if digest.hexdigest() != value["sha256"] or size != value["bytes"]:
            raise ValueError("Restored object bytes differ")
    evidence = {
        "backup_id": manifest["id"],
        "restored_at": datetime.now(timezone.utc).isoformat(),
        "tables_verified": len(manifest["table_counts"]),
        "objects_verified": len(manifest["objects"]),
        "gate_replays": replays,
        "secrets_metadata_match": True,
        "isolated_database": target_db,
        "isolated_bucket": target_bucket,
        "cleanup": cleanup,
        "separate_s3_endpoint": bool(target_s3_env),
        "explicit_recovery_database": bool(target_db_env),
    }
    if quarantine_activation:
        from infra.ops.restore_quarantine import quarantine

        with psycopg.connect(**db_args(target_db, recovery)) as connection:
            evidence["activation_quarantine"] = quarantine(connection, target_db)
            evidence["integrity_verified_before_activation_quarantine"] = True
    write_private(backup / "restore-evidence.json", evidence)
    if cleanup:
        for key in manifest["objects"]:
            client.delete_object(Bucket=target_bucket, Key=key)
        client.delete_bucket(Bucket=target_bucket)
        with psycopg.connect(**db_args("postgres", recovery), autocommit=True) as control:
            control.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(target_db)))
    print(
        f"Isolated restore verified: {evidence['tables_verified']} tables, {evidence['objects_verified']} objects, {replays} gate replays; source DB/bucket unchanged."
    )
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["create", "restore", "drill"])
    parser.add_argument("--env-file", type=Path, default=ROOT / ".local/dev-env.json")
    location = parser.add_mutually_exclusive_group(required=True)
    location.add_argument("--backup", type=Path)
    location.add_argument("--backup-root", type=Path, help="Create a new timestamped bundle here")
    parser.add_argument("--tools", type=Path, default=ROOT / ".local/backup-tools/postgresql/bin")
    parser.add_argument("--target-s3-env", type=Path)
    parser.add_argument(
        "--target-db-env", type=Path,
        help="Private TLS PostgreSQL recovery credentials; do not grant the application role CREATEDB",
    )
    parser.add_argument("--quarantine-activation", action="store_true")
    parser.add_argument("--target-db")
    parser.add_argument("--target-bucket")
    args = parser.parse_args()
    if args.backup_root is not None:
        if args.operation != "create":
            parser.error("--backup-root is for scheduled creation only")
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        args.backup = args.backup_root / f"backup-{stamp}-{uuid.uuid4().hex[:12]}"
    if args.operation == "create":
        create(args.env_file, args.backup, args.tools)
    elif args.operation == "restore":
        if not args.target_db or not args.target_bucket:
            parser.error("restore requires isolated target DB/bucket")
        restore(
            args.env_file,
            args.backup,
            args.tools,
            args.target_db,
            args.target_bucket,
            target_s3_env=args.target_s3_env,
            target_db_env=args.target_db_env,
            quarantine_activation=args.quarantine_activation,
        )
    else:
        create(args.env_file, args.backup, args.tools)
        suffix = uuid.uuid4().hex[:16]
        restore(
            args.env_file,
            args.backup,
            args.tools,
            "appsec_restore_" + suffix,
            "appsec-restore-" + suffix,
            cleanup=True,
            target_s3_env=args.target_s3_env,
            target_db_env=args.target_db_env,
            quarantine_activation=args.quarantine_activation,
        )


if __name__ == "__main__":
    main()
