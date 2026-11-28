"""Project-scoped source build contracts; bytes leave only through runner capabilities."""

import re
import uuid

from django.core.exceptions import ValidationError as DjangoValidationError
from django.http import FileResponse
from rest_framework import serializers

from services.dast.source_build import digest
from services.dast.source_build import validate_profiles as runtime_profiles

from .models import SourceSnapshot
from .storage import MAX_SOURCE, store


def validate_profiles(value):
    try:
        return runtime_profiles(value)
    except (ValueError, TypeError):
        raise serializers.ValidationError("Invalid immutable source build profiles") from None


def snapshot_for(project, application):
    try:
        return SourceSnapshot.objects.get(project=project, id=application["source_snapshot_id"])
    except (SourceSnapshot.DoesNotExist, DjangoValidationError, ValueError, TypeError, KeyError):
        raise serializers.ValidationError(
            "Select an existing source snapshot from this project"
        ) from None


def profile_for(template, application):
    profiles = validate_profiles(template.configuration.get("build_profiles", []))
    profile = next((p for p in profiles if p["id"] == application.get("build_profile")), None)
    if profile is None:
        raise serializers.ValidationError("Select an approved source build profile")
    return profile


def validate_application(project, template, application):
    if (
        not isinstance(application, dict)
        or set(application) - {"source_snapshot_id", "build_profile", "port", "health_path"}
        or template.mode != "local_docker"
    ):
        raise serializers.ValidationError("Source builds require a local Docker environment")
    snapshot = snapshot_for(project, application)
    profile = profile_for(template, application)
    path = application.get("health_path", "/")
    if (
        type(application.get("port")) is not int
        or not 1024 <= application["port"] <= 65535
        or not isinstance(path, str)
        or not path.startswith("/")
        or path.startswith("//")
        or len(path) > 1000
        or any(c in path for c in "\r\n#\\")
    ):
        raise serializers.ValidationError(
            "Source builds require an unprivileged port and relative health path"
        )
    return {
        "source_snapshot_id": str(snapshot.id),
        "build_profile": profile["id"],
        "port": application["port"],
        "health_path": path,
    }


def lease_source(env, op):
    app = env.configuration.get("application", {})
    if not app.get("source_snapshot_id"):
        return {}
    snapshot = snapshot_for(env.target.project, app)
    profile = profile_for(env.template, app)
    return {
        "source": {
            "snapshot_id": str(snapshot.id),
            "archive_sha256": snapshot.archive_sha256,
            "commit_sha": snapshot.origin.get("commit_sha", ""),
            "repository": snapshot.origin.get("web_url", ""),
            "input_path": "operations/" + str(op.id) + "/source",
        },
        "build_profile": profile,
    }


def complete_build(env, binding, evidence):
    snapshot = snapshot_for(env.target.project, env.configuration["application"])
    profile = profile_for(env.template, env.configuration["application"])
    expected = {
        "status": "built",
        "snapshot_id": str(snapshot.id),
        "archive_sha256": snapshot.archive_sha256,
        "commit_sha": snapshot.origin.get("commit_sha", ""),
        "repository": snapshot.origin.get("web_url", ""),
        "profile_id": profile["id"],
        "profile_sha256": digest(profile),
    }
    if (
        not isinstance(evidence, dict)
        or set(evidence) != set(expected) | {"stack", "image_id", "dockerfile_sha256"}
        or any(evidence.get(k) != v for k, v in expected.items())
        or not re.fullmatch(r"sha256:[a-f0-9]{64}", str(evidence.get("image_id", "")))
        or not re.fullmatch(r"[a-f0-9]{64}", str(evidence.get("dockerfile_sha256", "")))
        or evidence.get("stack") not in {"python", "node", "go", "dotnet", "static", "custom"}
        or (profile["stack"] != "auto" and evidence["stack"] != profile["stack"])
    ):
        raise serializers.ValidationError(
            "Source build evidence does not match this snapshot and immutable profile"
        )
    if expected["commit_sha"] and not re.fullmatch(r"[a-f0-9]{40,64}", expected["commit_sha"]):
        raise serializers.ValidationError("Source commit identity is invalid")
    # Normalize UUID representation even when a non-JSON caller invokes this helper.
    uuid.UUID(evidence["snapshot_id"])
    return {**expected, **{k: evidence[k] for k in ["stack", "image_id", "dockerfile_sha256"]}}


# Imported last: environments only imports these pure helpers inside request methods.
from .environments import Internal  # noqa: E402


class Source(Internal):
    def get(self, request, operation_id):
        env = self.operation.environment
        snapshot = snapshot_for(env.target.project, env.configuration.get("application", {}))
        return FileResponse(
            store().open(snapshot.object_key, MAX_SOURCE),
            content_type="application/zip",
            filename="source.zip",
        )

    post = get
