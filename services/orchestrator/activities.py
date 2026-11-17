"""Idempotent PostgreSQL side effects; safe after activity completion acknowledgement loss."""

from core.execution import aggregate_run, event, reap_expired
from core.models import ScannerJob, ScanRun
from django.db import close_old_connections, transaction
from temporalio import activity


@activity.defn
def advance_scan(run_id: str) -> str:
    close_old_connections()
    try:
        reap_expired()
        with transaction.atomic():
            run = ScanRun.objects.select_for_update().get(id=run_id, orchestration="temporal")
            if run.status == "preparing":
                ScannerJob.objects.filter(
                    run=run, status="blocked", depends_on__isnull=True
                ).update(status="queued")
                event(run, "queued")
            aggregate_run(run)
            return run.status
    finally:
        close_old_connections()
