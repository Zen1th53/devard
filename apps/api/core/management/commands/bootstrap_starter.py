"""Create the installer's first real project and a restricted local runner identity."""

import hashlib
import json
import secrets
import uuid
from pathlib import Path

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone

from core.models import AuditEvent, Membership, Organization, OrganizationMembership, Project
from core.runner_models import RunnerIdentity
from infra.production.configure import private


class Command(BaseCommand):
    def add_arguments(self, parser):
        parser.add_argument("--check", action="store_true")

    def handle(self, *args, **options):
        directory = Path("/starter")
        saved = directory / "installation.json"
        if options.get("check"):
            data = json.loads(saved.read_text())
            row = RunnerIdentity.objects.get(id=data["runner"])
            from core.runner_identities import usable

            started = int((directory / "started-at").read_text())
            if (
                not usable(row)
                or row.paused
                or row.last_seen_at is None
                or row.last_seen_at.timestamp() < started
            ):
                raise CommandError("Waiting for the starter runner heartbeat")
            self.stdout.write("Starter runner heartbeat verified")
            return
        if not saved.exists():
            private(
                saved,
                {
                    "organization": str(uuid.uuid4()),
                    "project": str(uuid.uuid4()),
                    "runner": str(uuid.uuid4()),
                    "token": "asoc_runner_" + secrets.token_urlsafe(32),
                },
            )
        data = json.loads(saved.read_text())
        admin_name = json.loads(Path("/runtime/admin.json").read_text())["username"]
        actor = get_user_model().objects.get(username=admin_name, is_superuser=True, is_active=True)
        with transaction.atomic():
            organization, org_created = Organization.objects.get_or_create(
                id=data["organization"], defaults={"name": "My organization"}
            )
            if org_created:
                OrganizationMembership.objects.create(
                    organization=organization, user=actor, role="owner"
                )
            project, created = Project.objects.get_or_create(
                id=data["project"],
                defaults={"organization": organization, "name": "My first project"},
            )
            if created:
                Membership.objects.create(project=project, user=actor, role="owner")
            digest = hashlib.sha256(data["token"].encode()).hexdigest()
            row, enrolled = RunnerIdentity.objects.get_or_create(
                id=data["runner"],
                defaults={
                    "project": project,
                    "created_by": actor,
                    "name": "Built-in static runner",
                    "token_sha256": digest,
                    "scanners": ["semgrep", "gitleaks", "syft", "grype"],
                    "admission": "approved",
                    "admitted_by": actor,
                    "admitted_at": timezone.now(),
                    "admission_reason": "Explicit single-host installation by the system administrator",
                },
            )
            if (
                row.revoked_at
                or row.paused
                or row.admission != "approved"
                or row.token_sha256 != digest
                or row.project_id != project.id
            ):
                raise CommandError(
                    "Starter runner was revoked or changed; operator action required"
                )
            if enrolled:
                AuditEvent.objects.create(
                    project=project,
                    actor=actor,
                    action="runner.starter_bootstrapped",
                    resource_id=row.id,
                )
        private(
            directory / "identities.json",
            {
                "APPSEC_RUNNER_IDENTITIES_JSON": json.dumps(
                    [{"id": str(row.id), "token": data["token"], "scanners": row.scanners}]
                )
            },
        )
        self.stdout.write("First project and project-scoped starter runner verified")
