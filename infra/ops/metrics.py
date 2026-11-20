"""Read-only operator metrics; emit a private Prometheus textfile or safe JSON.

No source, findings text, usernames, project IDs, credentials or endpoint URLs are
labels. Dependency probes report reachability, not workflow execution guarantees.
"""

import argparse
import json
import os
import socket
import sys
from datetime import timedelta
from pathlib import Path

from infra.ops.common import ROOT, load_env


def collect(env_file):
    load_env(env_file)
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    sys.path.insert(0, str(ROOT / "apps/api"))
    import django

    django.setup()
    from core.models import (
        GateEvaluation,
        MergeAttempt,
        OutboxEvent,
        ScannerJob,
        ScanRun,
        SecurityHold,
        SourceImport,
    )
    from core.runner_models import RunnerIdentity
    from core.tracker_models import SonarSubmission
    from django.db import connection
    from django.utils import timezone

    now = timezone.now()
    values = {}
    dependencies = {}
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            cursor.fetchone()
        dependencies["postgres"] = True
        values = {
            "appsec_active_runs": ScanRun.objects.filter(
                status__in=["pending", "preparing", "queued", "running", "processing", "cancelling"]
            ).count(),
            "appsec_queued_sonar_submissions": SonarSubmission.objects.filter(status="queued").count(),
            "appsec_running_sonar_submissions": SonarSubmission.objects.filter(status="running",deadline__gt=now).count(),
            "appsec_queued_jobs": ScannerJob.objects.filter(status="queued").count(),
            "appsec_running_jobs": ScannerJob.objects.filter(status="running").count(),
            "appsec_failed_jobs": ScannerJob.objects.filter(status="failed").count(),
            "appsec_registered_nonrevoked_runners": RunnerIdentity.objects.filter(
                revoked_at__isnull=True
            ).count(),
            "appsec_recently_seen_runners": RunnerIdentity.objects.filter(
                revoked_at__isnull=True, last_seen_at__gte=now - timedelta(minutes=5)
            ).count(),
            "appsec_active_security_holds": SecurityHold.objects.filter(
                released_at__isnull=True, expires_at__gt=now
            ).count(),
            "appsec_unknown_merge_attempts": MergeAttempt.objects.filter(status="unknown").count(),
            "appsec_pending_dispatch_events": OutboxEvent.objects.filter(
                kind="run.created", run__orchestration="temporal", delivered_at__isnull=True
            ).count(),
            "appsec_failed_source_imports": SourceImport.objects.filter(status="failed").count(),
            "appsec_pass_gates_expiring_soon": GateEvaluation.objects.filter(
                status="pass", expires_at__gt=now, expires_at__lte=now + timedelta(hours=1)
            ).count(),
        }
        oldest = (
            ScannerJob.objects.filter(status="queued")
            .order_by("created_at")
            .values_list("created_at", flat=True)
            .first()
        )
        values["appsec_oldest_queued_job_seconds"] = (
            max(0, int((now - oldest).total_seconds())) if oldest else 0
        )
    except Exception:
        dependencies["postgres"] = False
    try:
        from core.storage import check_artifact_store

        check_artifact_store()
        dependencies["artifact_store"] = True
    except Exception:
        dependencies["artifact_store"] = False
    from django.conf import settings

    try:
        host, port = settings.TEMPORAL_ADDRESS.rsplit(":", 1)
        with socket.create_connection((host, int(port)), timeout=3):
            pass
        dependencies["temporal_tcp"] = True
    except Exception:
        dependencies["temporal_tcp"] = False
    values["appsec_metrics_generated_timestamp_seconds"] = int(now.timestamp())
    return {
        "dependencies": dependencies,
        "gauges": values,
        "status": "ready" if all(dependencies.values()) else "degraded",
    }


def prometheus(value):
    lines = []
    for name, number in sorted(value["gauges"].items()):
        lines.extend([f"# TYPE {name} gauge", f"{name} {number}"])
    lines.append("# TYPE appsec_dependency_reachable gauge")
    for dependency, reachable in sorted(value["dependencies"].items()):
        lines.append(
            f'appsec_dependency_reachable{{dependency="{dependency}"}} {1 if reachable else 0}'
        )
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", type=Path, default=ROOT / ".local/dev-env.json")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    value = collect(args.env_file)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        temporary = args.output.with_name(args.output.name + ".tmp")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as output:
            output.write(prometheus(value))
        os.replace(temporary, args.output)
        args.output.chmod(0o600)
    print(json.dumps(value, sort_keys=True))
    if value["status"] != "ready":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
