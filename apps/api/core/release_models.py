from django.conf import settings
from django.db import models

from .models import Entity


class ReleasePublication(Entity):
    project = models.ForeignKey("core.Project", on_delete=models.PROTECT)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    idempotency_key = models.CharField(max_length=128)
    tag = models.CharField(max_length=200)
    commit_sha = models.CharField(max_length=40)
    pipeline_id = models.PositiveBigIntegerField()
    expected_gate_id = models.UUIDField()
    publisher = models.JSONField(default=dict)
    status = models.CharField(max_length=20, default="pending")
    code = models.CharField(max_length=100, default="awaiting_publication")
    finished_at = models.DateTimeField(null=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["project", "idempotency_key"], name="release_idempotency"
            ),
            models.UniqueConstraint(
                fields=["project", "tag"],
                condition=~models.Q(status="rejected"),
                name="release_active_tag",
            ),
        ]
