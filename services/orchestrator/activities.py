"""Idempotent PostgreSQL side effects; safe after activity completion acknowledgement loss."""

from core.execution import event, reap_expired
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
                job = ScannerJob.objects.select_for_update().get(run=run)
                job.status = "queued"
                job.save(update_fields=["status"])
                event(run, "queued")
            return run.status
    finally:
        close_old_connections()
