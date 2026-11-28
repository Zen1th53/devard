"""One-time local operator bootstrap; subsequent assignments use audited admin API."""

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from core.models import SystemAuditEvent


class Command(BaseCommand):
    help = "Assign the first ASOC Administrator to an existing active account"

    def add_arguments(self, parser):
        parser.add_argument("--username", required=True)
        parser.add_argument("--reason", required=True)

    def handle(self, *args, **options):
        reason = options["reason"].strip()
        if not 3 <= len(reason) <= 2000:
            raise CommandError("A reason of 3–2000 characters is required")
        with transaction.atomic():
            users = list(get_user_model().objects.select_for_update().order_by("id"))
            user = next(
                (u for u in users if u.username == options["username"] and u.is_active), None
            )
            if user is None:
                raise CommandError("Existing active account required")
            if any(u.is_superuser and u.is_active for u in users):
                raise CommandError("An administrator already exists; use Administration → Users")
            user.is_superuser = True
            user.save(update_fields=["is_superuser"])
            SystemAuditEvent.objects.create(
                actor=user,
                action="system_administrator.bootstrapped",
                resource=str(user.pk),
                reason=reason,
                changes={"system_role": "administrator", "source": "local_operator_command"},
            )
        self.stdout.write(
            self.style.SUCCESS(
                f"ASOC Administrator assigned to {user.username}; credentials unchanged"
            )
        )
