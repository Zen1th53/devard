import subprocess
import time
from datetime import timedelta
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import close_old_connections, transaction
from django.utils import timezone

from core.authorization import has_permission
from core.codeql_ci import process_next
from core.codeql_findings import complete
from core.models import PersonalCodeQLJob
from core.personal_codeql import permitted
from services.codeql.runtime import scan


def allowed(job):
    return permitted(job.owner, job.snapshot.project) and all(
        has_permission(job.owner, job.snapshot.project, p)
        for p in ("source:read", "scan:run:static")
    )


def process(bundle, context):
    jobs = PersonalCodeQLJob.objects.filter(
        owner_id=settings.CODEQL_PERSONAL_OWNER,
        snapshot__project_id__in=settings.CODEQL_PERSONAL_PROJECTS,
    )
    jobs.filter(status="running", started_at__lt=timezone.now() - timedelta(minutes=20)).update(
        status="failed", finished_at=timezone.now(), diagnostic="Истёк срок выполнения"
    )
    with transaction.atomic():
        job = (
            jobs.select_for_update(skip_locked=True, of=("self",))
            .filter(status="queued")
            .select_related("owner", "snapshot__project")
            .order_by("created_at")
            .first()
        )
        if not job:
            return False
        job.status = "running"
        job.started_at = timezone.now()
        job.save(update_fields=["status", "started_at"])
    result = {"status": "failed", "diagnostic": "Исполнитель CodeQL недоступен"}
    try:
        if not allowed(job):
            raise ValueError("Доступ к снимку отозван")
        report = scan(job, bundle, context)
        job.owner.refresh_from_db()
        if not allowed(job):
            raise ValueError("Доступ к снимку отозван")
        complete(job, report)
        return True
    except ValueError as error:
        result["diagnostic"] = str(error)[:120]
    except (OSError, subprocess.SubprocessError, KeyError, TypeError):
        pass
    jobs.filter(pk=job.pk, status="running").update(**result, finished_at=timezone.now())
    return True


class Command(BaseCommand):
    help = "Process CodeQL CI jobs and personal scan requests"

    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true")
        parser.add_argument(
            "--bundle",
            type=Path,
            default=settings.BASE_DIR / ".local/codeql-single-user/bundle.tar.gz",
        )
        parser.add_argument("--context", default="colima-appsec-gitlab")

    def handle(self, *args, **options):
        if not settings.CODEQL_CI_PROJECTS and not (
            settings.CODEQL_PERSONAL_OWNER and settings.CODEQL_PERSONAL_PROJECTS
        ):
            raise CommandError("Configure CodeQL CI projects or the personal owner and projects")
        while True:
            close_old_connections()
            worked = process_next(options["bundle"], options["context"])
            if settings.CODEQL_PERSONAL_OWNER and settings.CODEQL_PERSONAL_PROJECTS:
                worked = process(options["bundle"], options["context"]) or worked
            if options["once"]:
                return
            if not worked:
                time.sleep(2)
