"""Exercise nonempty quarantine branches in an isolated real restored PostgreSQL DB.

Synthetic authority/work states are inserted only AFTER restoring a checked dump;
this is a regression test, separate from the original byte/replay restore proof.
"""

import argparse
import sys
import uuid
from pathlib import Path

import psycopg
from psycopg import sql

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from infra.ops.backup import checked_manifest, client_args, db_args, run_client, setup  # noqa: E402
from infra.ops.common import write_private  # noqa: E402
from infra.ops.restore_quarantine import quarantine  # noqa: E402


def login_allowed(target, username, password):
    from django.contrib.auth.backends import ModelBackend
    from django.db import connections
    from django.test import override_settings

    class RestoredUserRouter:
        def db_for_read(self, model, **hints):
            if model._meta.app_label == "auth":
                return "restore_probe"
            return None

    connections.databases["restore_probe"] = {
        **connections["default"].settings_dict,
        "NAME": target,
    }
    try:
        with override_settings(DATABASE_ROUTERS=[RestoredUserRouter()]):
            return (
                ModelBackend().authenticate(None, username=username, password=password) is not None
            )
    finally:
        connections["restore_probe"].close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup", type=Path, required=True)
    args = parser.parse_args()
    setup(ROOT / ".local/dev-env.json")
    checked_manifest(args.backup)
    target = "appsec_restore_quarantine_" + uuid.uuid4().hex[:16]
    with psycopg.connect(**db_args("postgres"), autocommit=True) as control:
        control.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(target)))
    try:
        run_client(
            client_args("pg_restore", target, ROOT / ".local/backup-tools/postgresql/bin")
            + ["--exit-on-error", "--no-owner", "--no-acl", str(args.backup / "database.dump")]
        )
        with psycopg.connect(**db_args(target)) as connection:
            from django.contrib.auth.hashers import make_password

            password = "isolated-restore-regression-only"
            username = connection.execute(
                "UPDATE auth_user SET is_active=true,password=%s WHERE id=(SELECT id FROM auth_user LIMIT 1) RETURNING username",
                (make_password(password),),
            ).fetchone()[0]
            # These fixtures deliberately reinstate captured state only in the throwaway DB.
            statements = [
                "UPDATE core_riskwaiver SET status='approved' WHERE id=(SELECT id FROM core_riskwaiver LIMIT 1)",
                "UPDATE core_scanrun SET status='running' WHERE id=(SELECT id FROM core_scanrun LIMIT 1)",
                "UPDATE core_scannerjob SET status='queued' WHERE id=(SELECT id FROM core_scannerjob LIMIT 1)",
                "UPDATE core_jobattempt SET status='running' WHERE id=(SELECT id FROM core_jobattempt LIMIT 1)",
                "UPDATE core_dastrun SET status='running' WHERE id=(SELECT id FROM core_dastrun LIMIT 1)",
            ]
            for statement in statements:
                assert connection.execute(statement).rowcount == 1, "Regression fixture missing"
            connection.commit()
            assert login_allowed(target, username, password)
            result = quarantine(connection, target)
            for label in [
                "waivers_revoked",
                "attempts_cancelled",
                "jobs_cancelled",
                "runs_cancelled",
                "dast_runs_cancelled",
            ]:
                assert result["changes"][label] >= 1, label
            assert result["changes"]["human_users_disabled"] >= 1
            connection.commit()
            assert not login_allowed(target, username, password)
            result["inactive_human_login_denied"] = True
            result["synthetic_state_regression"] = True
            write_private(ROOT / ".local/evidence/restore-quarantine-regression.json", result)
        print(
            "Real isolated restored-DB regression passed: approved waiver and all active work cancelled"
        )
    finally:
        with psycopg.connect(**db_args("postgres"), autocommit=True) as control:
            control.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(target)))


if __name__ == "__main__":
    main()
