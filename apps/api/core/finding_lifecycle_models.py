"""Comparable source-context lifecycle and reversible cross-tool correlation."""

from django.conf import settings
from django.db import models

from .models import Entity


class FindingContextState(Entity):
    finding = models.ForeignKey("core.Finding", on_delete=models.PROTECT)
    lineage_sha256 = models.CharField(max_length=64)
    scanner = models.CharField(max_length=40)
    scope_sha256 = models.CharField(max_length=64)
    source_scope = models.JSONField()
    status = models.CharField(max_length=16, default="open")
    revision = models.PositiveIntegerField(default=0)
    first_seen_run = models.ForeignKey(
        "core.ScanRun", on_delete=models.PROTECT, related_name="finding_context_first_seen"
    )
    last_seen_run = models.ForeignKey(
        "core.ScanRun", on_delete=models.PROTECT, related_name="finding_context_last_seen"
    )
    last_checked_run = models.ForeignKey(
        "core.ScanRun", on_delete=models.PROTECT, related_name="finding_context_last_checked"
    )
    fixed_in_run = models.ForeignKey(
        "core.ScanRun", null=True, on_delete=models.PROTECT, related_name="finding_context_fixed"
    )

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["finding", "lineage_sha256", "scanner", "scope_sha256"],
                name="finding_context_identity",
            )
        ]


class FindingLifecycleEvent(Entity):
    context = models.ForeignKey(FindingContextState, on_delete=models.PROTECT)
    run = models.ForeignKey("core.ScanRun", on_delete=models.PROTECT)
    previous_status = models.CharField(max_length=16)
    status = models.CharField(max_length=16)
    reason = models.TextField()


class FindingReconciliation(Entity):
    run = models.OneToOneField("core.ScanRun", on_delete=models.PROTECT)
    status = models.CharField(max_length=16)
    code = models.CharField(max_length=60)
    baseline_run_ids = models.JSONField(default=list)
    changes = models.PositiveIntegerField(default=0)


class CorrelationLink(Entity):
    left = models.ForeignKey(
        "core.Finding", on_delete=models.PROTECT, related_name="correlations_left"
    )
    right = models.ForeignKey(
        "core.Finding", on_delete=models.PROTECT, related_name="correlations_right"
    )
    kind = models.CharField(
        max_length=20, choices=[("hypothesis", "Hypothesis"), ("confirmed", "Confirmed")]
    )
    active = models.BooleanField(default=True)
    revision = models.PositiveIntegerField(default=0)
    reason = models.TextField()
    updated_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["left", "right"], name="correlation_pair"),
            models.CheckConstraint(
                condition=~models.Q(left=models.F("right")), name="correlation_not_self"
            ),
        ]


class CorrelationEvent(Entity):
    link = models.ForeignKey(CorrelationLink, on_delete=models.PROTECT)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    revision = models.PositiveIntegerField()
    kind = models.CharField(max_length=20)
    active = models.BooleanField()
    reason = models.TextField()

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["link", "revision"], name="correlation_revision")
        ]
