"""Explicit publication of a previously scanned tag through a dedicated GitLab project bot."""

import json
import os
import re
import stat
from pathlib import Path
from urllib.parse import quote

import requests
from django.conf import settings
from django.db import transaction
from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework import serializers
from rest_framework.response import Response
from rest_framework.views import APIView

from . import gitlab, gitlab_release, merge_broker, trackers
from .authorization import authorize, has_permission
from .models import AuditEvent, Project, ReleasePublication, RepositoryConnection
from .project_views import StrictInput
from .repositories import verified_binding
from .services import Conflict

Rejected = merge_broker.Rejected
REMOTE_ERRORS = (gitlab.FetchError, requests.RequestException)


def load_binding(project):
    """Endpoint and project come exclusively from the verified source binding."""
    path = Path(
        os.environ.get(
            "APPSEC_GITLAB_RELEASE_CONFIG", settings.BASE_DIR / ".local/gitlab-release.json"
        )
    )
    try:
        with path.open() as handle:
            info = os.fstat(handle.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_mode & 0o077
                or info.st_size > 1024 * 1024
            ):
                raise ValueError()
            value = json.load(handle)["bindings"][str(project.id)]
        connection = RepositoryConnection.objects.get(project=project)
        source = verified_binding(connection)
        token = value["token"]
        tags = value["allowed_tags"]
        if (
            value["instance_id"] != source["instance_id"]
            or value["project_id"] != source["project_id"]
            or type(value["bot_user_id"]) is not int
            or value["bot_user_id"] < 1
            or not isinstance(token, str)
            or not 8 <= len(token) <= 4096
            or token == source["token"]
            or any(c.isspace() or c == "\x00" for c in token)
            or not isinstance(tags, list)
            or not 1 <= len(tags) <= 20
            or any(
                not isinstance(t, str) or not re.fullmatch(r"[a-zA-Z0-9*._/-]{1,200}", t)
                for t in tags
            )
        ):
            raise ValueError()
        other_bots = (
            *merge_broker.merge_config()["merge_credentials"].values(),
            *trackers.config()["bindings"].values(),
        )
        for other in other_bots:
            if other.get("instance_id") == value["instance_id"] and (
                other.get("token") == token or other.get("bot_user_id") == value["bot_user_id"]
            ):
                raise ValueError()
        return source, {**value, "url": source["url"], "connection_revision": connection.revision}
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        gitlab.FetchError,
        RepositoryConnection.DoesNotExist,
        gitlab.SourceUnavailable,
        trackers.Unavailable,
    ):
        raise Rejected("publisher_not_configured") from None


def verify_publisher(source, binding, tag):
    """Prove the current credential belongs to a live project token of the expected bot."""
    if not gitlab.allowed_ref(tag, binding["allowed_tags"]):
        raise Rejected("publication_tag_not_allowed")
    status, identity = merge_broker.remote(
        binding, "/personal_access_tokens/self", global_path=True
    )
    if (
        status != 200
        or not isinstance(identity, dict)
        or type(identity.get("id")) is not int
        or identity.get("user_id") != binding["bot_user_id"]
        or identity.get("active") is not True
        or identity.get("revoked") is not False
        or identity.get("scopes") != ["api"]
    ):
        raise Rejected("publisher_identity_invalid")
    # The project's own token registry proves ownership; a PAT or group token cannot match.
    token_path = f"/access_tokens/{identity['id']}"
    status, record = merge_broker.remote(source, token_path)
    if status in {401, 403, 404}:
        status, record = merge_broker.remote(binding, token_path)
    if (
        status != 200
        or not isinstance(record, dict)
        or record.get("id") != identity["id"]
        or record.get("user_id") != binding["bot_user_id"]
        or record.get("active") is not True
        or record.get("revoked") is not False
        or record.get("scopes") != ["api"]
        or record.get("access_level") not in (30, 40)
    ):
        raise Rejected("publisher_scope_invalid")
    # GitLab applies the most permissive overlapping protected-tag rule.
    allowed = False
    for page in range(1, 11):
        rules = gitlab.get(binding, f"/protected_tags?per_page=100&page={page}")
        if not isinstance(rules, list) or len(rules) > 100:
            raise Rejected("release_protection_unknown")
        for rule in rules:
            if not isinstance(rule, dict) or not isinstance(rule.get("name"), str):
                raise Rejected("release_protection_unknown")
            pattern = re.escape(rule["name"]).replace(r"\*", ".*")
            if not re.fullmatch(pattern, tag):
                continue
            levels = rule.get("create_access_levels")
            if not isinstance(levels, list) or not all(isinstance(entry, dict) for entry in levels):
                raise Rejected("release_protection_unknown")
            for entry in levels:
                if entry.get("user_id") == binding["bot_user_id"]:
                    allowed = True
                elif all(entry.get(k) is None for k in ("user_id", "group_id", "deploy_key_id")):
                    access = entry.get("access_level")
                    if type(access) is int and 0 < access <= record["access_level"]:
                        allowed = True
        if len(rules) < 100:
            break
    else:
        raise Rejected("release_protection_unknown")
    if not allowed:
        raise Rejected("publisher_tag_permission_missing")


def binding_identity(binding):
    return {
        "instance_url": binding["url"],
        "project_id": binding["project_id"],
        "bot_user_id": binding["bot_user_id"],
        "connection_revision": binding["connection_revision"],
    }


def finish(row, status, code):
    row.status = status
    row.code = code
    row.finished_at = timezone.now() if status in {"published", "rejected", "conflict"} else None
    row.save(update_fields=["status", "code", "finished_at"])
    AuditEvent.objects.create(
        project=row.project, actor=row.actor, action="release." + status, resource_id=row.id
    )
    return row


def description(row):
    return f"AppSec release {row.id}\nCommit {row.commit_sha}\nPipeline {row.pipeline_id}\nSecurity Gate {row.expected_gate_id}"


def matches(row, release):
    if not isinstance(release, dict):
        return False
    author = release.get("author")
    commit = release.get("commit")
    return (
        release.get("tag_name") == row.tag
        and release.get("description") == description(row)
        and isinstance(author, dict)
        and author.get("id") == row.publisher.get("bot_user_id")
        and isinstance(commit, dict)
        and commit.get("id") == row.commit_sha
    )


def reserve(actor, project_id, payload, key):
    with transaction.atomic():
        project = Project.objects.select_for_update(no_key=True).get(pk=project_id)
        authorize(actor, project_id, "release:publish")
        existing = ReleasePublication.objects.filter(project=project, idempotency_key=key).first()
        if existing:
            if existing.actor_id != actor.id or any(
                getattr(existing, k) != v for k, v in payload.items()
            ):
                raise Conflict()
            return existing, False
        if (
            ReleasePublication.objects.filter(project=project, tag=payload["tag"])
            .exclude(status="rejected")
            .exists()
        ):
            raise Conflict("У тега уже есть попытка публикации. Проверьте её результат.")
        row = ReleasePublication.objects.create(
            project=project, actor=actor, idempotency_key=key, **payload
        )
        AuditEvent.objects.create(
            project=project, actor=actor, action="release.requested", resource_id=row.id
        )
        try:
            _, binding = load_binding(project)
            row.publisher = binding_identity(binding)
            row.save(update_fields=["publisher"])
        except Rejected as exc:
            return finish(row, "rejected", exc.code), False
        return row, True


def publish(actor, project_id, payload, key):
    row, send = reserve(actor, project_id, payload, key)
    if not send:
        return row
    with transaction.atomic():
        project = Project.objects.select_for_update(no_key=True).get(pk=project_id)
        row.refresh_from_db()
        if row.status not in {"pending", "unknown"}:
            return row
        actor.refresh_from_db()
        if not has_permission(actor, project, "release:publish"):
            return finish(row, "rejected", "publisher_authority_changed")
        try:
            source, binding = load_binding(project)
            if binding_identity(binding) != row.publisher:
                raise Rejected("publisher_identity_changed")
            verify_publisher(source, binding, row.tag)
            current = gitlab_release.evidence(project, row.tag, row.commit_sha, row.pipeline_id)
            if not current["allowed"]:
                raise Rejected(current["code"])
            if (
                current["gate_id"] != row.expected_gate_id
                or current["expires_at"] <= timezone.now()
            ):
                raise Rejected("release_gate_changed")
        except Rejected as exc:
            return finish(row, "rejected", exc.code)
        except REMOTE_ERRORS:
            return finish(row, "rejected", "publisher_unavailable")
        # No 'ref' is supplied: GitLab cannot create a missing tag during publication.
        try:
            status, release = merge_broker.remote(
                binding,
                "/releases",
                method="POST",
                payload={
                    "tag_name": row.tag,
                    "name": row.tag,
                    "description": description(row),
                },
            )
        except REMOTE_ERRORS:
            return finish(row, "unknown", "publication_outcome_unknown")
        if status == 201 and matches(row, release):
            return finish(row, "published", "published")
        if status in (400, 401, 403, 404, 422):
            return finish(row, "rejected", "gitlab_rejected_publication")
        return finish(row, "unknown", "publication_outcome_unknown")


def reconcile(actor, project_id, attempt_id):
    with transaction.atomic():
        project = Project.objects.select_for_update(no_key=True).get(pk=project_id)
        authorize(actor, project_id, "release:publish")
        row = get_object_or_404(ReleasePublication, project=project, pk=attempt_id)
        if row.status not in {"pending", "unknown"}:
            return row
        try:
            connection = RepositoryConnection.objects.get(project=project)
            reader = verified_binding(connection)
            if (
                row.publisher.get("instance_url") != reader["url"]
                or row.publisher.get("project_id") != reader["project_id"]
            ):
                raise Rejected("publisher_identity_changed")
            status, release = merge_broker.remote(reader, "/releases/" + quote(row.tag, safe=""))
        except (Rejected, RepositoryConnection.DoesNotExist, *REMOTE_ERRORS):
            return finish(row, "unknown", "publication_outcome_unknown")
        if status == 200 and matches(row, release):
            return finish(row, "published", "publication_reconciled")
        if status == 200:
            return finish(row, "conflict", "release_identity_conflict")
        return finish(row, "unknown", "publication_outcome_unknown")


class Candidate(StrictInput):
    tag = serializers.CharField(max_length=200)
    commit_sha = serializers.RegexField(r"^[a-f0-9]{40}$")
    pipeline_id = serializers.IntegerField(min_value=1, max_value=2**63 - 1)
    expected_gate_id = serializers.UUIDField()


def metadata(row):
    return {
        k: getattr(row, k)
        for k in (
            "id",
            "tag",
            "commit_sha",
            "pipeline_id",
            "expected_gate_id",
            "status",
            "code",
            "created_at",
            "finished_at",
        )
    }


class Publications(APIView):
    def get(self, request, id):
        project = authorize(request.user, id, "gate:read")
        try:
            load_binding(project)
            configured = True
        except Rejected:
            configured = False
        rows = ReleasePublication.objects.filter(project=project).order_by("-created_at")[:20]
        return Response(
            {
                "configured": configured,
                "can_publish": has_permission(request.user, project, "release:publish"),
                "results": [metadata(row) for row in rows],
            },
            headers={"Cache-Control": "no-store"},
        )

    def post(self, request, id):
        authorize(request.user, id, "release:publish")
        data = Candidate(data=request.data)
        data.is_valid(raise_exception=True)
        key = request.headers.get("Idempotency-Key", "")
        if not key or len(key) > 128:
            raise serializers.ValidationError("Idempotency-Key required (max 128)")
        row = publish(request.user, id, data.validated_data, key)
        return Response(
            metadata(row),
            status=200
            if row.status == "published"
            else 202
            if row.status in {"unknown", "pending"}
            else 409,
        )


class Reconcile(APIView):
    def post(self, request, id, attempt_id):
        authorize(request.user, id, "release:publish")
        if request.data:
            raise serializers.ValidationError("Expected an empty body")
        return Response(metadata(reconcile(request.user, id, attempt_id)))
