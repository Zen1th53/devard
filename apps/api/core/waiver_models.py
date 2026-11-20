"""Independent, expiring risk acceptance bound to a finding and immutable snapshot."""

from django.conf import settings
from django.db import models

from .models import Entity


class RiskWaiver(Entity):
    class Status(models.TextChoices):
        REQUESTED = "requested"
        APPROVED = "approved"
        REJECTED = "rejected"
        REVOKED = "revoked"

    finding = models.ForeignKey("core.Finding", on_delete=models.PROTECT)
    snapshot = models.ForeignKey("core.SourceSnapshot", on_delete=models.PROTECT)
    context_sha256 = models.CharField(max_length=64)
    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="requested_risk_waivers"
    )
    rationale = models.TextField()
    compensating_controls = models.TextField()
    expires_at = models.DateTimeField()
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.REQUESTED)
    revision = models.PositiveIntegerField(default=0)
    decided_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        on_delete=models.PROTECT,
        related_name="decided_risk_waivers",
    )
    decided_at = models.DateTimeField(null=True)
    decision_reason = models.TextField(blank=True)
    revoked_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        on_delete=models.PROTECT,
        related_name="revoked_risk_waivers",
    )
    revoked_at = models.DateTimeField(null=True)
    revoke_reason = models.TextField(blank=True)

    class Meta:
        indexes = [
            models.Index(fields=["finding", "snapshot", "status"], name="waiver_finding_snapshot")
        ]
        constraints = [
            models.CheckConstraint(
                condition=~models.Q(requested_by=models.F("decided_by")),
                name="waiver_no_self_approval",
            ),
        ]
