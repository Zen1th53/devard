"""Project-scoped worker identities; source projects never receive credential plaintext."""

from django.conf import settings
from django.db import models

from .models import Entity


class RunnerPool(Entity):
    name = models.CharField(max_length=100)
    description = models.TextField(blank=True)
    network_zone = models.CharField(max_length=100)
    scope = models.CharField(max_length=20, default="projects")
    group = models.ForeignKey("core.Group", null=True, on_delete=models.PROTECT)
    projects = models.ManyToManyField("core.Project", related_name="runner_pools")
    templates = models.ManyToManyField("core.EnvironmentTemplate", related_name="runner_pools")
    scanners = models.JSONField(default=list)
    paused = models.BooleanField(default=False)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)


class RunnerIdentity(Entity):
    project = models.ForeignKey("core.Project", on_delete=models.PROTECT)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    name = models.CharField(max_length=100)
    token_sha256 = models.CharField(max_length=64, unique=True)
    pool = models.ForeignKey(
        RunnerPool, null=True, on_delete=models.PROTECT, related_name="runners"
    )
    paused = models.BooleanField(default=False)
    max_concurrent = models.PositiveIntegerField(default=1)
    admission = models.CharField(max_length=20, default="pending")
    admitted_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        on_delete=models.PROTECT,
        related_name="admitted_runners",
    )
    admitted_at = models.DateTimeField(null=True)
    admission_reason = models.TextField(blank=True)
    revision = models.PositiveIntegerField(default=1)
    scanners = models.JSONField()
    revoked_at = models.DateTimeField(null=True)
    last_seen_at = models.DateTimeField(null=True)


class RunnerAttemptBinding(models.Model):
    attempt = models.OneToOneField("core.JobAttempt", primary_key=True, on_delete=models.PROTECT)
    runner = models.ForeignKey(RunnerIdentity, on_delete=models.PROTECT)
    credential_revision = models.PositiveIntegerField()


class RunnerEnrollment(Entity):
    pool = models.ForeignKey(RunnerPool, null=True, on_delete=models.PROTECT)
    project = models.ForeignKey("core.Project", on_delete=models.PROTECT)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    name = models.CharField(max_length=100)
    scanners = models.JSONField()
    token_sha256 = models.CharField(max_length=64, unique=True)
    expires_at = models.DateTimeField()
    consumed_at = models.DateTimeField(null=True)
    revoked_at = models.DateTimeField(null=True)
