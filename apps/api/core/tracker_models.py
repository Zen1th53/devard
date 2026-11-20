"""Project-bound external issue mappings and durable create attempts."""

from django.conf import settings
from django.db import models

from .models import Entity


class IssueTracker(Entity):
    project = models.OneToOneField("core.Project", on_delete=models.PROTECT)
    secret_ref = models.CharField(max_length=100)
    credential_sha256 = models.CharField(max_length=64, blank=True)
    issued_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    revision = models.PositiveIntegerField(default=1)
    enabled = models.BooleanField(default=True)


class IssueAttempt(Entity):
    tracker = models.ForeignKey(IssueTracker, on_delete=models.PROTECT)
    finding = models.ForeignKey("core.Finding", on_delete=models.PROTECT)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    idempotency_key = models.CharField(max_length=128)
    reason = models.TextField()
    tracker_revision = models.PositiveIntegerField()
    binding = models.JSONField()
    status = models.CharField(max_length=20, default="pending")
    code = models.CharField(max_length=100, blank=True)
    finished_at = models.DateTimeField(null=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["tracker", "idempotency_key"], name="issue_create_idempotency"
            )
        ]


class FindingIssue(Entity):
    tracker = models.ForeignKey(IssueTracker, on_delete=models.PROTECT)
    finding = models.ForeignKey("core.Finding", on_delete=models.PROTECT)
    attempt = models.OneToOneField(IssueAttempt, on_delete=models.PROTECT)
    remote_iid = models.PositiveBigIntegerField()
    web_url = models.URLField(max_length=1000)
    state = models.CharField(max_length=20)
    last_synced_at = models.DateTimeField()

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["tracker", "finding"], name="finding_issue_mapping"),
            models.UniqueConstraint(fields=["tracker", "remote_iid"], name="remote_issue_mapping"),
        ]


class JiraIssueLink(Entity):
    finding = models.OneToOneField("core.Finding", on_delete=models.PROTECT)
    origin = models.URLField(max_length=500)
    project_number = models.CharField(max_length=20)
    issue_number = models.CharField(max_length=20)
    issue_key = models.CharField(max_length=64)
    status_label = models.CharField(max_length=100)
    last_synced_at = models.DateTimeField()


class SonarSubmission(Entity):
    """External analysis of an immutable GitLab snapshot."""
    run = models.ForeignKey("core.ScanRun", on_delete=models.PROTECT)
    requested_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    request_key = models.UUIDField()
    binding_hash = models.CharField(max_length=64)
    status = models.CharField(max_length=16, default="queued")
    runner = models.ForeignKey("core.RunnerIdentity", on_delete=models.PROTECT, null=True)
    runner_revision = models.PositiveIntegerField(null=True)
    lease_hash = models.CharField(max_length=64, blank=True)
    deadline = models.DateTimeField(null=True)
    finished_at = models.DateTimeField(null=True)
    ce_task_id = models.CharField(max_length=128, blank=True)
    ci_evidence = models.JSONField(null=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["run", "request_key"], name="sonar_submission_idempotency")]
