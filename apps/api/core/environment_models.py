"""Project environments retain the DAST target identity across UI and CI."""

from django.conf import settings
from django.db import models

from .models import Entity


class EnvironmentTemplate(Entity):
    project = models.ForeignKey("core.Project", on_delete=models.PROTECT)
    name = models.CharField(max_length=200)
    mode = models.CharField(max_length=20)
    configuration = models.JSONField(default=dict)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    reason = models.TextField()


class EnvironmentSettings(models.Model):
    project = models.OneToOneField("core.Project", primary_key=True, on_delete=models.PROTECT)
    simplified_local_approval = models.BooleanField(default=False)


class Environment(models.Model):
    target = models.OneToOneField(
        "core.DastTarget", primary_key=True, on_delete=models.PROTECT, related_name="environment"
    )
    runner = models.ForeignKey("core.RunnerIdentity", null=True, on_delete=models.PROTECT)
    pool = models.ForeignKey("core.RunnerPool", null=True, on_delete=models.PROTECT)
    template = models.ForeignKey(EnvironmentTemplate, on_delete=models.PROTECT)
    configuration = models.JSONField(default=dict)
    runtime_binding = models.JSONField(default=dict)
    build_evidence = models.JSONField(default=dict)
    state = models.CharField(max_length=20, default="draft")
    administrative_approval_revision = models.PositiveIntegerField(null=True)
    verified_revision = models.PositiveIntegerField(null=True)
    verified_at = models.DateTimeField(null=True)
    verified_configuration_sha256 = models.CharField(max_length=64, blank=True)
    review_history = models.JSONField(default=list)
    checks = models.JSONField(default=list)


class EnvironmentOperation(Entity):
    environment = models.ForeignKey(
        Environment, on_delete=models.PROTECT, related_name="operations"
    )
    target_revision = models.PositiveIntegerField()
    runner = models.ForeignKey("core.RunnerIdentity", null=True, on_delete=models.PROTECT)
    runner_revision = models.PositiveIntegerField(null=True)
    kind = models.CharField(max_length=20)
    status = models.CharField(max_length=20, default="queued")
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    deadline = models.DateTimeField(null=True)
    finished_at = models.DateTimeField(null=True)
    checks = models.JSONField(default=list)
    configuration_sha256 = models.CharField(max_length=64, blank=True)
    completion_sha256 = models.CharField(max_length=64, blank=True)
    build_evidence = models.JSONField(default=dict)
    attestation_challenge = models.CharField(max_length=64, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["environment"],
                condition=models.Q(status__in=["queued", "running"]),
                name="environment_one_operation",
            )
        ]


class EnvironmentOIDCChallenge(Entity):
    environment = models.ForeignKey(Environment, on_delete=models.PROTECT)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    target_revision = models.PositiveIntegerField()
    configuration_sha256 = models.CharField(max_length=64)
    state_sha256 = models.CharField(max_length=64, unique=True)
    browser_sha256 = models.CharField(max_length=64)
    verifier = models.CharField(max_length=128)
    nonce = models.CharField(max_length=128)
    redirect_uri = models.CharField(max_length=1000)
    expires_at = models.DateTimeField()
    consumed_at = models.DateTimeField(null=True)


class EnvironmentDeploymentAttestation(Entity):
    environment = models.ForeignKey(
        Environment, on_delete=models.PROTECT, related_name="deployment_attestations"
    )
    operation = models.OneToOneField(EnvironmentOperation, on_delete=models.PROTECT)
    target_revision = models.PositiveIntegerField()
    configuration_sha256 = models.CharField(max_length=64)
    runner = models.ForeignKey("core.RunnerIdentity", on_delete=models.PROTECT)
    runner_revision = models.PositiveIntegerField()
    repository = models.URLField(max_length=1000)
    commit_sha = models.CharField(max_length=40)
    image_id = models.CharField(max_length=71)
    deployment_id = models.CharField(max_length=200)
    observed_at = models.DateTimeField()
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True)


class EnvironmentRequest(Entity):
    project = models.ForeignKey("core.Project", on_delete=models.PROTECT)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    revision = models.PositiveIntegerField(default=1)
    status = models.CharField(max_length=20, default="pending")
    configuration = models.JSONField(default=dict)
    history = models.JSONField(default=list)
    environment = models.OneToOneField(Environment, null=True, on_delete=models.PROTECT)
