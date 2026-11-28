"""Fresh external deployment claims observed only by the selected authenticated worker.

The trusted deployer endpoint is an explicitly approved metadata authority. These receipts
prove authenticated observation, not independent cryptographic provenance of the OCI image.
"""

import hmac
import re
import secrets
from datetime import datetime, timedelta
from datetime import timezone as dt_timezone

from django.db import transaction
from django.utils import timezone
from rest_framework import serializers
from rest_framework.response import Response
from rest_framework.views import APIView

from . import dast, environments, runner_pools
from .authorization import authorize
from .dast_models import DastRun
from .environment_models import EnvironmentDeploymentAttestation, EnvironmentOperation
from .models import RepositoryConnection, SourceSnapshot
from .runner_identities import usable
from .services import Conflict

FIELDS = {
    "repository_field": "repository",
    "commit_field": "commit_sha",
    "image_field": "image_id",
    "deployment_id_field": "deployment_id",
    "challenge_field": "challenge",
}


def validate_probe(project, value):
    if not isinstance(value, dict) or set(value) - {
        "path",
        "repository",
        "expected_deployment_id",
        "max_age_seconds",
        *FIELDS,
    }:
        raise serializers.ValidationError("Invalid deployment probe configuration")
    path = value.get("path")
    repo = value.get("repository")
    identifier = value.get("expected_deployment_id")
    if (
        not isinstance(path, str)
        or not re.fullmatch(r"/[A-Za-z0-9_./-]{0,999}", path)
        or "//" in path
        or "/.." in path
    ):
        raise serializers.ValidationError("Deployment probe requires a concrete same-origin path")
    if (
        not isinstance(repo, str)
        or not RepositoryConnection.objects.filter(project=project, web_url=repo).exists()
    ):
        raise serializers.ValidationError(
            "Deployment probe repository must be connected to this project"
        )
    if (
        not isinstance(identifier, str)
        or not 1 <= len(identifier) <= 200
        or any(ord(c) < 32 for c in identifier)
    ):
        raise serializers.ValidationError("Expected deployment identity is required")
    ttl = value.get("max_age_seconds", 900)
    if type(ttl) is not int or not 60 <= ttl <= 3600:
        raise serializers.ValidationError("Deployment attestation lifetime must be 60–3600 seconds")
    normalized = {**value, "max_age_seconds": ttl}
    for field, default in FIELDS.items():
        name = value.get(field, default)
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", name):
            raise serializers.ValidationError(
                "Deployment probe field names must be simple JSON keys"
            )
        normalized[field] = name
    if len({normalized[key] for key in FIELDS}) != len(FIELDS):
        raise serializers.ValidationError("Deployment probe fields must be distinct")
    return normalized


def valid(row, env=None):
    env = env or row.environment
    return bool(
        row.revoked_at is None
        and row.expires_at > timezone.now()
        and row.target_revision == env.target.revision
        and runner_pools.environment_worker(env, row.runner)
        and row.runner_revision == row.runner.revision
        and usable(row.runner)
        and row.configuration_sha256 == environments.configuration_digest(env)
        and environments.is_ready(env.target)
    )


def current(env):
    row = (
        env.deployment_attestations.select_related("runner", "environment__template")
        .order_by("-created_at")
        .first()
    )
    return row if row is not None and valid(row, env) else None


def data(row, env=None):
    return {
        "id": str(row.id),
        "repository": row.repository,
        "commit_sha": row.commit_sha,
        "image_id": row.image_id,
        "deployment_id": row.deployment_id,
        "observed_at": row.observed_at.isoformat(),
        "expires_at": row.expires_at.isoformat(),
        "runner_id": str(row.runner_id),
        "target_revision": row.target_revision,
        "valid": valid(row, env),
    }


def binding_data(row):
    return {
        **{
            key: value
            for key, value in data(row).items()
            if key not in {"valid", "runner_id", "target_revision"}
        },
        "observed_at": row.observed_at.timestamp(),
        "expires_at": row.expires_at.timestamp(),
    }


def revoke(env):
    env.deployment_attestations.filter(revoked_at__isnull=True).update(revoked_at=timezone.now())


class Attestations(APIView):
    def get(self, request, id, target_id):
        env = environments.get_env(request.user, id, target_id)
        rows = list(
            env.deployment_attestations.select_related("runner").order_by("-created_at")[:20]
        )
        latest = rows[0] if rows and valid(rows[0], env) else None
        return Response(
            {
                "current": data(latest, env) if latest else None,
                "results": [data(row, env) for row in rows],
            }
        )

    def post(self, request, id, target_id):
        if not isinstance(request.data, dict) or set(request.data) != {"revision"}:
            raise serializers.ValidationError(
                "Only the current revision is accepted; SHA is observed by the runner"
            )
        op = queue(request.user, id, target_id, request.data.get("revision"))
        return Response(environments.operation_data(op), status=201)


@transaction.atomic
def queue(actor, project_id, target_id, revision):
    env = environments.get_env(actor, project_id, target_id, "target:edit", lock=True)
    authorize(actor, project_id, "scan:run:dast")
    if dast.uses_auth(env.target):
        authorize(actor, project_id, "authprofile:use")
    if type(revision) is not int or revision != env.target.revision:
        raise serializers.ValidationError("Current environment revision required")
    if (
        env.template.mode != "existing"
        or not env.target.origin.startswith("https://")
        or not env.template.configuration.get("deployment_probe")
        or not environments.is_ready(env.target)
    ):
        raise serializers.ValidationError(
            "Approve and check an HTTPS existing environment with an administrator-configured deployment probe"
        )
    environments.expire(env.target.project)
    if (
        env.operations.filter(status__in=environments.ACTIVE).exists()
        or DastRun.objects.filter(target=env.target, status__in=environments.ACTIVE).exists()
    ):
        raise Conflict("Wait for active environment operations or scans")
    revoke(env)
    op = EnvironmentOperation.objects.create(
        environment=env,
        target_revision=env.target.revision,
        runner=env.runner,
        kind="attest_deployment",
        created_by=actor,
        attestation_challenge=secrets.token_urlsafe(32),
    )
    environments.audit(
        env.target.project, actor, "environment.deployment_attestation_queued", op.id
    )
    return op


def prepare_ci(run, spec):
    from .environment_models import Environment

    env = (
        Environment.objects.select_related("target", "template")
        .filter(target_id=spec["target"], target__project=run.project, template__mode="existing")
        .first()
    )
    if env is None:
        return True
    if not spec.get("attestation_operation_id"):
        operation = queue(run.created_by, run.project_id, env.target_id, spec["revision"])
        spec["attestation_operation_id"] = str(operation.id)
        run.save(update_fields=["profile"])
        return False
    operation = EnvironmentOperation.objects.filter(
        id=spec["attestation_operation_id"],
        environment=env,
        target_revision=spec["revision"],
        created_by=run.created_by,
    ).first()
    if operation is None:
        raise ValueError("deployment_attestation_operation_missing")
    if operation.status in {"queued", "running"}:
        environments.expire(env.target.project)
        operation.refresh_from_db()
        return operation.status not in {"queued", "running"}
    return True


def record(env, operation, observation):
    probe = env.template.configuration.get("deployment_probe", {})
    fields = {"repository", "commit_sha", "image_id", "deployment_id", "observed_at", "challenge"}
    if (
        not isinstance(observation, dict)
        or set(observation) != fields
        or any(not isinstance(observation[k], str) for k in fields - {"observed_at"})
    ):
        raise serializers.ValidationError("A normalized deployment observation is required")
    if (
        not hmac.compare_digest(observation["challenge"], operation.attestation_challenge)
        or not operation.attestation_challenge
        or observation["repository"] != probe.get("repository")
        or observation["deployment_id"] != probe.get("expected_deployment_id")
        or not re.fullmatch(r"[a-f0-9]{40}", observation["commit_sha"])
        or not re.fullmatch(r"sha256:[a-f0-9]{64}", observation["image_id"])
    ):
        raise serializers.ValidationError(
            "Deployment challenge, identity or repository did not match the approved probe"
        )
    now = timezone.now()
    stamp = observation["observed_at"]
    if (
        type(stamp) not in {float, int}
        or not operation.created_at.timestamp() - 30 <= stamp <= now.timestamp() + 30
    ):
        raise serializers.ValidationError("Deployment observation is not fresh")
    observed = datetime.fromtimestamp(stamp, dt_timezone.utc)
    expiry = min(observed, now) + timedelta(seconds=probe["max_age_seconds"])
    if expiry <= now:
        raise serializers.ValidationError("Deployment observation expired")
    repo = RepositoryConnection.objects.filter(
        project=env.target.project, web_url=observation["repository"]
    ).first()
    if (
        not repo
        or not SourceSnapshot.objects.filter(
            project=env.target.project,
            origin__kind="gitlab",
            origin__remote_project_id=repo.remote_project_id,
            origin__web_url=repo.web_url,
            origin__commit_sha=observation["commit_sha"],
        ).exists()
    ):
        raise serializers.ValidationError(
            "Import the exact observed GitLab commit before attesting its deployment"
        )
    if not environments.is_ready(env.target):
        raise serializers.ValidationError("Environment approval changed while observing deployment")
    row = EnvironmentDeploymentAttestation.objects.create(
        environment=env,
        operation=operation,
        target_revision=env.target.revision,
        configuration_sha256=operation.configuration_sha256,
        runner=operation.runner,
        runner_revision=operation.runner_revision,
        repository=observation["repository"],
        commit_sha=observation["commit_sha"],
        image_id=observation["image_id"],
        deployment_id=observation["deployment_id"],
        observed_at=observed,
        expires_at=expiry,
    )
    environments.audit(
        env.target.project, operation.created_by, "environment.deployment_attested", row.id
    )
    return row


def validate_scan_evidence(run, health, status):
    expected = run.profile.get("deployment_attestation")
    actual = health.get("deployment_attestation")
    if not expected:
        if actual is not None:
            raise serializers.ValidationError("Unexpected deployment attestation evidence")
        return
    keys = {
        "id",
        "repository",
        "commit_sha",
        "image_id",
        "deployment_id",
        "before_verified",
        "after_verified",
    }
    if actual is not None and (
        not isinstance(actual, dict)
        or set(actual) != keys
        or any(
            actual.get(key) != expected.get(key)
            for key in keys - {"before_verified", "after_verified"}
        )
        or any(type(actual.get(key)) is not bool for key in ["before_verified", "after_verified"])
    ):
        raise serializers.ValidationError("Invalid deployment attestation scan evidence")
    if status in {"completed", "partial"}:
        if (
            not actual
            or not actual["before_verified"]
            or not actual["after_verified"]
            or expected["expires_at"] <= timezone.now().timestamp()
        ):
            raise serializers.ValidationError(
                "Deployment must match the current attestation before and after scanning"
            )
        env = run.target.environment
        row = current(env)
        if row is None or str(row.id) != expected["id"]:
            raise serializers.ValidationError(
                "Deployment attestation expired, changed or was revoked"
            )
