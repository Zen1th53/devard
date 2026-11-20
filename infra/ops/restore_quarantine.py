"""Explicit, irreversible activation fence for isolated appsec_restore_* databases only."""

import argparse
import hashlib
import json
from pathlib import Path

import psycopg

from infra.ops.backup import SAFE_DB, db_args
from infra.ops.common import ROOT, load_env, write_private


def quarantine(connection, expected_database):
    """Keep historical evidence intact while retiring restored authority and work."""
    if not SAFE_DB.fullmatch(expected_database) or expected_database == db_args()["dbname"]:
        raise ValueError("Quarantine requires an isolated appsec_restore_* database")
    with connection.transaction():
        actual = connection.execute("SELECT current_database()").fetchone()[0]
        if actual != expected_database:
            raise ValueError("Connected database does not match isolated quarantine target")
        # No services may use this database during restore. Serialize repeated operator calls.
        connection.execute("SELECT pg_advisory_xact_lock(738204219)")
        history = historical_gates(connection)
        counts = {}
        operations = {
            "projects_fenced": "UPDATE core_project SET security_revision=security_revision+1",
            "ci_trust_disabled": "UPDATE core_citrust SET enabled=false,revision=revision+1 WHERE enabled",
            "merge_brokers_disabled": "UPDATE core_mergebroker SET enabled=false,revision=revision+1 WHERE enabled",
            "issue_trackers_disabled": "UPDATE core_issuetracker SET enabled=false,revision=revision+1 WHERE enabled",
            "ci_tokens_revoked": "UPDATE core_citoken SET revoked_at=now() WHERE revoked_at IS NULL",
            "runners_revoked": "UPDATE core_runneridentity SET revoked_at=now(),revision=revision+1 WHERE revoked_at IS NULL",
            "waivers_revoked": "UPDATE core_riskwaiver SET status='revoked',revoked_at=now(),revision=revision+1,revoke_reason='restore_activation_quarantine' WHERE status IN ('requested','approved')",
            "targets_disabled": "UPDATE core_dasttarget SET enabled=false,approved_by_id=NULL,approved_at=NULL,auth_ref='',revision=revision+1,approval_reason='restore_activation_quarantine'",
            "human_users_disabled": "UPDATE auth_user SET is_active=false WHERE is_active",
            "sessions_purged": "DELETE FROM django_session",
            "attempts_cancelled": "UPDATE core_jobattempt SET status='cancelled',finished_at=now(),diagnostic_code='restore_activation_quarantine' WHERE status IN ('leased','running','collecting')",
            "jobs_cancelled": "UPDATE core_scannerjob SET status='cancelled',coverage='partial',fencing_token=fencing_token+1,diagnostic_code='restore_activation_quarantine' WHERE status IN ('blocked','queued','running','collecting','processing')",
            "runs_cancelled": "UPDATE core_scanrun SET status='cancelled',coverage='partial',finished_at=now() WHERE status NOT IN ('completed','partial','failed','cancelled','timed_out')",
            "dast_runs_cancelled": "UPDATE core_dastrun SET status='cancelled',coverage='partial',finished_at=now(),cancelled_at=now(),diagnostic_code='restore_activation_quarantine' WHERE status IN ('queued','running')",
            "dispatch_retired": "UPDATE core_outboxevent SET delivered_at=now() WHERE delivered_at IS NULL",
        }
        if connection.execute("SELECT to_regclass('core_personalcodeqljob')").fetchone()[0]:
            operations["personal_codeql_cancelled"] = "UPDATE core_personalcodeqljob SET status='cancelled',finished_at=now() WHERE status IN ('queued','running')"
        if connection.execute("SELECT to_regclass('core_sonarsubmission')").fetchone()[0]:
            operations["sonar_submissions_cancelled"] = "UPDATE core_sonarsubmission SET status='cancelled',finished_at=now() WHERE status IN ('queued','running')"
        for label, statement in operations.items():
            counts[label] = connection.execute(statement).rowcount
        verify_quarantined(connection)
        if historical_gates(connection) != history:
            raise ValueError("Quarantine changed immutable historical gate evidence")
        return {
            "database": expected_database,
            "quarantined": True,
            "historical_gate_sha256": history,
            "changes": counts,
        }


def historical_gates(connection):
    digest = hashlib.sha256()
    for table in ("core_gateevaluation", "core_dastgateevaluation"):
        for row in connection.execute("SELECT row_to_json(g) FROM " + table + " g ORDER BY id"):
            digest.update(json.dumps(row[0], sort_keys=True, default=str).encode())
    return digest.hexdigest()


def verify_quarantined(connection):
    # Gate rows remain immutable; changed epochs make historical PASS ineffective.
    checks = {
        "effective_static_pass": "SELECT count(*) FROM core_gateevaluation g JOIN core_scanrun r ON r.id=g.run_id JOIN core_project p ON p.id=r.project_id WHERE g.status='pass' AND COALESCE((g.inputs->>'security_revision')::integer,0)=p.security_revision",
        "effective_dynamic_pass": "SELECT count(*) FROM core_dastgateevaluation g JOIN core_dasttarget t ON t.id=g.target_id JOIN core_project p ON p.id=t.project_id WHERE g.status='pass' AND (g.inputs->>'security_revision')::integer=p.security_revision",
        "active_ci_trust": "SELECT count(*) FROM core_citrust WHERE enabled",
        "active_merge": "SELECT count(*) FROM core_mergebroker WHERE enabled",
        "active_tracker": "SELECT count(*) FROM core_issuetracker WHERE enabled",
        "active_ci_tokens": "SELECT count(*) FROM core_citoken WHERE revoked_at IS NULL",
        "active_runners": "SELECT count(*) FROM core_runneridentity WHERE revoked_at IS NULL",
        "active_waivers": "SELECT count(*) FROM core_riskwaiver WHERE status IN ('requested','approved')",
        "active_targets": "SELECT count(*) FROM core_dasttarget WHERE enabled OR approved_at IS NOT NULL OR auth_ref<>''",
        "active_human_users": "SELECT count(*) FROM auth_user WHERE is_active",
        "sessions": "SELECT count(*) FROM django_session",
        "active_runs": "SELECT count(*) FROM core_scanrun WHERE status NOT IN ('completed','partial','failed','cancelled','timed_out')",
        "active_jobs": "SELECT count(*) FROM core_scannerjob WHERE status IN ('blocked','queued','running','collecting','processing')",
        "active_attempts": "SELECT count(*) FROM core_jobattempt WHERE status IN ('leased','running','collecting')",
        "active_dynamic_runs": "SELECT count(*) FROM core_dastrun WHERE status IN ('queued','running')",
        "pending_dispatch": "SELECT count(*) FROM core_outboxevent WHERE delivered_at IS NULL",
    }
    if connection.execute("SELECT to_regclass('core_sonarsubmission')").fetchone()[0]:
        checks["active_sonar_submissions"] = "SELECT count(*) FROM core_sonarsubmission WHERE status IN ('queued','running')"
    if connection.execute("SELECT to_regclass('core_personalcodeqljob')").fetchone()[0]:
        checks["active_personal_codeql"] = "SELECT count(*) FROM core_personalcodeqljob WHERE status IN ('queued','running')"
    for name, statement in checks.items():
        if connection.execute(statement).fetchone()[0]:
            raise ValueError("Restored authority was not quarantined: " + name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", type=Path, default=ROOT / ".local/dev-env.json")
    parser.add_argument("--target-db", required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    load_env(args.env_file)
    if not SAFE_DB.fullmatch(args.target_db) or args.target_db == db_args()["dbname"]:
        parser.error("Only an isolated appsec_restore_* database can be quarantined")
    with psycopg.connect(**db_args(args.target_db)) as connection:
        result = quarantine(connection, args.target_db)
    write_private(args.evidence, result)
    print("Isolated restored authority quarantined; historical gate evidence retained")


if __name__ == "__main__":
    main()
