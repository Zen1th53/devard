"""Project-scoped worker identities; source projects never receive credential plaintext."""

from django.conf import settings
from django.db import models

from .models import Entity


class RunnerIdentity(Entity):
    project = models.ForeignKey("core.Project", on_delete=models.PROTECT)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    name = models.CharField(max_length=100)
    token_sha256 = models.CharField(max_length=64, unique=True)
    revision = models.PositiveIntegerField(default=1)
    scanners = models.JSONField()
    revoked_at = models.DateTimeField(null=True)
    last_seen_at = models.DateTimeField(null=True)


class RunnerAttemptBinding(models.Model):
    attempt = models.OneToOneField("core.JobAttempt", primary_key=True, on_delete=models.PROTECT)
    runner = models.ForeignKey(RunnerIdentity, on_delete=models.PROTECT)
    credential_revision = models.PositiveIntegerField()
