"""Dynamic analysis has environment identity, never a fabricated code snapshot."""

from django.conf import settings
from django.db import models

from .models import Entity


class DastTarget(Entity):
    project = models.ForeignKey("core.Project", on_delete=models.PROTECT)
    name = models.CharField(max_length=200)
    origin = models.URLField(max_length=500)
    network_ref = models.CharField(max_length=100)
    auth_ref = models.CharField(max_length=100, blank=True)
    max_rps = models.PositiveSmallIntegerField(default=5)
    revision = models.PositiveIntegerField(default=1)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="created_dast_targets"
    )
    approved_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        on_delete=models.PROTECT,
        related_name="approved_dast_targets",
    )
    workflow_history = models.JSONField(default=list)
    last_modified_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        on_delete=models.PROTECT,
        related_name="modified_dast_targets",
    )
    approved_at = models.DateTimeField(null=True)
    approval_reason = models.TextField(blank=True)
    openapi = models.JSONField(default=dict)
    enabled = models.BooleanField(default=True)


class DastBatch(Entity):
    target = models.ForeignKey(DastTarget, on_delete=models.PROTECT)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    idempotency_key = models.CharField(max_length=128)
    request_sha256 = models.CharField(max_length=64)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["target", "idempotency_key"], name="dast_batch_request_unique")]


class DastRun(Entity):
    batch = models.ForeignKey(DastBatch, null=True, on_delete=models.PROTECT, related_name="runs")
    batch_position = models.PositiveSmallIntegerField(default=0)
    target = models.ForeignKey(DastTarget, on_delete=models.PROTECT)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    target_revision = models.PositiveIntegerField()
    scanner = models.CharField(max_length=20)
    profile = models.JSONField()
    idempotency_key = models.CharField(max_length=128)
    request_sha256 = models.CharField(max_length=64)
    status = models.CharField(max_length=20, default="queued")
    coverage = models.CharField(max_length=20, default="unknown")
    diagnostic_code = models.CharField(max_length=100, blank=True)
    runner = models.ForeignKey("core.RunnerIdentity", null=True, on_delete=models.PROTECT)
    runner_revision = models.PositiveIntegerField(null=True)
    deadline = models.DateTimeField(null=True)
    finished_at = models.DateTimeField(null=True)
    report_sha256 = models.CharField(max_length=64, blank=True)
    finalize_sha256 = models.CharField(max_length=64, blank=True)
    cancelled_at = models.DateTimeField(null=True)
    health = models.JSONField(default=dict)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["target", "idempotency_key"], name="dast_target_request_unique"
            ),
            models.UniqueConstraint(
                fields=["target"],
                condition=models.Q(status="running"),
                name="dast_one_target_running",
            ),
        ]


class DastOccurrence(Entity):
    run = models.ForeignKey(DastRun, on_delete=models.PROTECT)
    finding = models.ForeignKey(
        "core.Finding", on_delete=models.PROTECT, related_name="dynamic_occurrences"
    )
    template_id = models.CharField(max_length=200)
    endpoint = models.CharField(max_length=1000)
    method = models.CharField(max_length=10, default="GET")
    cwe = models.CharField(max_length=30, blank=True)
    description = models.TextField(blank=True)
    remediation = models.TextField(blank=True)
    evidence = models.JSONField(default=dict)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["run", "finding"], name="dast_run_finding_unique")
        ]
