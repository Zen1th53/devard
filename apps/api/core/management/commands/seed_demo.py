import os

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from core.models import Membership, Organization, OrganizationMembership, Project


class Command(BaseCommand):
    help = "Create local demo project and developer/viewer accounts; passwords from environment"

    @transaction.atomic
    def handle(self, *args, **options):
        password = os.environ.get("APPSEC_DEMO_PASSWORD")
        if not password or len(password) < 12:
            raise CommandError("Set APPSEC_DEMO_PASSWORD (at least 12 characters)")
        organization, _ = Organization.objects.get_or_create(name="Local demo")
        project, _ = Project.objects.get_or_create(organization=organization, name="Python demo")
        for username, role in (
            ("developer", "developer"),
            ("viewer", "viewer"),
            ("owner", "owner"),
        ):
            user, created = get_user_model().objects.get_or_create(username=username)
            if created:
                user.set_password(password)
                user.save(update_fields=["password"])
            Membership.objects.get_or_create(user=user, project=project, role=role)
            OrganizationMembership.objects.get_or_create(
                user=user,
                organization=organization,
                defaults={"role": "owner" if role == "owner" else "member"},
            )
        self.stdout.write(f"Demo project: {project.id}; existing passwords unchanged")
