"""Target-specific DAST verdicts do not fabricate code snapshots or authorize merges."""

from django.conf import settings
from django.db import models

from .models import Entity


class DastGateEvaluation(Entity):
    target = models.ForeignKey("core.DastTarget", on_delete=models.PROTECT)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    policy = models.ForeignKey("core.PolicyVersion", on_delete=models.PROTECT)
    evaluated_at = models.DateTimeField()
    expires_at = models.DateTimeField(null=True)
    status = models.CharField(max_length=20)
    input_sha256 = models.CharField(max_length=64)
    inputs = models.JSONField()
    reasons = models.JSONField()
