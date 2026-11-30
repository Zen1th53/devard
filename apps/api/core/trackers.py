"""Explicit GitLab issue publication using separate project-bound write credentials."""

import fcntl
import hashlib
import json
import os
import stat
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

import requests
from django.conf import settings
from django.db import DatabaseError, transaction
from django.http import Http404
from django.utils import timezone
from rest_framework import serializers
from rest_framework.exceptions import APIException
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import accessible_projects, authorize, has_permission
from .gitlab import config as source_config
from .models import AuditEvent, Finding, Project
from .project_views import StrictInput
from .services import Conflict
from .tracker_models import FindingIssue, IssueAttempt, IssueTracker


class Unavailable(APIException):
    status_code = 503
    default_detail = "GitLab issue integration is unavailable; no automatic create retry was sent"


def config_path():
    return Path(
        os.environ.get("APPSEC_TRACKER_CONFIG", settings.BASE_DIR / ".local/gitlab-tracker.json")
    )


def config():
    path = config_path()
    if not path.exists():
        return {"bindings": {}}
    try:
        info = path.stat()
        if (
            info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) & 0o077
            or info.st_size > 1024 * 1024
        ):
            raise ValueError()
        data = json.loads(path.read_text())
        if not isinstance(data.get("bindings"), dict):
            raise ValueError()
        return data
    except (OSError, ValueError, TypeError):
        raise Unavailable() from None


def credential_digest(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def binding(tracker):
    try:
        value = config()["bindings"][tracker.secret_ref]
        instance = source_config()["instances"][value["instance_id"]]
        url = instance["url"].rstrip("/")
        parsed = urlsplit(url)
        local = (
            settings.GITLAB_LOCAL_HTTP
            and parsed.scheme == "http"
            and parsed.hostname in {"127.0.0.1", "::1"}
        )
        if (
            (tracker.credential_sha256 and tracker.credential_sha256 != credential_digest(value))
            or str(value["platform_project_id"]) != str(tracker.project_id)
            or instance.get("organization_id") not in {None, str(tracker.project.organization_id)}
            or (parsed.scheme != "https" and not local)
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.path
            or parsed.query
            or parsed.fragment
            or type(value["project_id"]) is not int
            or value["project_id"] < 1
            or type(value["bot_user_id"]) is not int
            or value["bot_user_id"] < 1
            or not isinstance(value["token"], str)
            or not 8 <= len(value["token"]) <= 4096
            or any(c in value["token"] for c in "\r\n\x00")
        ):
            raise ValueError()
        return {**value, "url": url}
    except (KeyError, ValueError, TypeError):
        raise Unavailable() from None


def public_binding(b):
    return {k: b[k] for k in ["url", "project_id", "bot_user_id", "instance_id"]}


def remote(b, path, method="GET", payload=None, params=None, global_path=False):
    try:
        with requests.Session() as session:
            session.trust_env = False
            session.verify = os.environ.get("REQUESTS_CA_BUNDLE") or True
            prefix = "" if global_path else "/projects/" + str(b["project_id"])
            with session.request(
                method,
                b["url"] + "/api/v4" + prefix + path,
                json=payload,
                params=params,
                headers={"PRIVATE-TOKEN": b["token"]},
                timeout=(3, 15),
                allow_redirects=False,
                stream=True,
            ) as response:
                chunks = []
                size = 0
                deadline = time.monotonic() + 20
                for chunk in response.iter_content(16384):
                    size += len(chunk)
                    if size > 2 * 1024 * 1024 or time.monotonic() > deadline:
                        raise Unavailable()
                    chunks.append(chunk)
                data = json.loads(b"".join(chunks)) if chunks else {}
                return response.status_code, data
    except (requests.RequestException, ValueError):
        raise Unavailable() from None


def manager(actor, project_id):
    authorize(actor, project_id, "repository:edit")
    return authorize(actor, project_id, "credential:write")


def usable(tracker):
    tracker.refresh_from_db()
    tracker.issued_by.refresh_from_db()
    return tracker.enabled and all(
        has_permission(tracker.issued_by, tracker.project, a)
        for a in ["repository:edit", "credential:write"]
    )


def verify(tracker):
    if not usable(tracker):
        raise Unavailable()
    b = binding(tracker)
    status, user = remote(b, "/user", global_path=True)
    if status != 200 or user.get("id") != b["bot_user_id"] or user.get("state") != "active":
        raise Unavailable()
    status, project = remote(b, "")
    if (
        status != 200
        or project.get("id") != b["project_id"]
        or project.get("issues_enabled") is not True
    ):
        raise Unavailable()
    return b


def get_finding(actor, id, action="findings:read"):
    finding = Finding.objects.filter(id=id, project__in=accessible_projects(actor)).first()
    if finding is None:
        raise Http404
    authorize(actor, finding.project_id, action)
    return finding


def tracker_for(finding):
    tracker = IssueTracker.objects.filter(project=finding.project).first()
    if tracker is None:
        raise serializers.ValidationError("Project issue tracker is not configured")
    return tracker


def issue_metadata(row):
    return {
        "id": row.id,
        "remote_iid": row.remote_iid,
        "web_url": row.web_url,
        "state": row.state,
        "last_synced_at": row.last_synced_at,
    }


def attempt_metadata(row):
    return {
        "id": row.id,
        "status": row.status,
        "code": row.code,
        "reason": row.reason,
        "created_at": row.created_at,
        "finished_at": row.finished_at,
    }


def reject(row, code):
    row.status = "rejected"
    row.code = code
    row.finished_at = timezone.now()
    row.save(update_fields=["status", "code", "finished_at"])
    AuditEvent.objects.create(
        project=row.finding.project,
        actor=row.actor,
        action="issue.create_rejected",
        resource_id=row.id,
    )


def accept(row, b, data):
    url = data.get("web_url", "")
    if (
        type(data.get("iid")) is not int
        or data["iid"] < 1
        or data.get("state") not in {"opened", "closed"}
        or data.get("author", {}).get("id") != row.binding["bot_user_id"]
        or not isinstance(url, str)
        or len(url) > 1000
        or not url.startswith(b["url"] + "/")
        or urlsplit(url).netloc != urlsplit(b["url"]).netloc
        or ("AppSec integration reference: " + str(row.id)) not in data.get("description", "")
    ):
        raise Unavailable()
    issue, _ = FindingIssue.objects.get_or_create(
        tracker=row.tracker,
        finding=row.finding,
        defaults={
            "attempt": row,
            "remote_iid": data["iid"],
            "web_url": url,
            "state": data["state"],
            "last_synced_at": timezone.now(),
        },
    )
    if issue.remote_iid != data["iid"]:
        raise Conflict("A different issue is already linked")
    row.status = "created"
    row.code = "created"
    row.finished_at = timezone.now()
    row.save(update_fields=["status", "code", "finished_at"])
    AuditEvent.objects.create(
        project=row.finding.project, actor=row.actor, action="issue.created", resource_id=issue.id
    )
    return issue


def same_remote_scope(b, captured):
    return all(b.get(k) == captured.get(k) for k in ("url", "project_id", "instance_id"))


def reconcile(row):
    b = binding(row.tracker)
    if not same_remote_scope(b, row.binding):
        raise Conflict("Tracker binding changed; reconcile with the original administrator binding")
    status, rows = remote(
        b,
        "/issues",
        params={
            "scope": "all",
            "state": "all",
            "search": str(row.id),
            "in": "description",
            "per_page": 100,
        },
    )
    if status != 200 or not isinstance(rows, list):
        raise Unavailable()
    marker = "AppSec integration reference: " + str(row.id)
    matches = [
        r
        for r in rows
        if marker in (r.get("description") or "")
        and r.get("author", {}).get("id") == row.binding["bot_user_id"]
    ]
    if len(matches) == 1:
        accept(row, b, matches[0])
    elif len(matches) > 1:
        row.code = "multiple_remote_matches"
        row.save(update_fields=["code"])
    else:
        row.code = "remote_outcome_unresolved"
        row.save(update_fields=["code"])
    return row


def create_issue(actor, finding_id, key, reason):
    finding = get_finding(actor, finding_id, "finding:issue")
    if not key or len(key) > 128:
        raise serializers.ValidationError("Idempotency-Key required (max 128)")
    with transaction.atomic():
        Project.objects.select_for_update(no_key=True).get(id=finding.project_id)
        authorize(actor, finding.project_id, "finding:issue")
        tracker = tracker_for(finding)
        previous = IssueAttempt.objects.filter(tracker=tracker, idempotency_key=key).first()
        if previous:
            if (
                previous.finding_id != finding.id
                or previous.actor_id != actor.id
                or previous.reason != reason
            ):
                raise Conflict()
            return reconcile(previous) if previous.status in {"pending", "unknown"} else previous
        if FindingIssue.objects.filter(tracker=tracker, finding=finding).exists():
            raise Conflict("Finding already has a linked issue")
        if IssueAttempt.objects.filter(
            tracker=tracker, finding=finding, status__in=["pending", "unknown"]
        ).exists():
            raise Conflict("Reconcile the existing issue attempt; no duplicate create")
        b = verify(tracker)
        row = IssueAttempt.objects.create(
            tracker=tracker,
            finding=finding,
            actor=actor,
            idempotency_key=key,
            reason=reason,
            tracker_revision=tracker.revision,
            binding=public_binding(b),
        )
        AuditEvent.objects.create(
            project=finding.project,
            actor=actor,
            action="issue.create_requested",
            resource_id=row.id,
        )
    started = False
    try:
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(id=finding.project_id)
            authorize(actor, finding.project_id, "finding:issue")
            row.refresh_from_db()
            tracker.refresh_from_db()
            if row.status != "pending" or tracker.revision != row.tracker_revision:
                reject(row, "tracker_changed")
                return row
            b = verify(tracker)
            if public_binding(b) != row.binding:
                reject(row, "tracker_changed")
                return row
            # Deliberately omit source, paths, raw evidence, scanner text and local reasons.
            payload = {
                "title": "AppSec finding " + str(finding.id) + " (" + finding.severity + ")",
                "description": "AppSec finding ID: "
                + str(finding.id)
                + "\nSeverity: "
                + finding.severity
                + "\n\nAppSec integration reference: "
                + str(row.id)
                + "\n\nReview and triage evidence in AppSec. Closing this issue does not prove remediation.",
                "confidential": True,
            }
            started = True
            try:
                status, data = remote(b, "/issues", method="POST", payload=payload)
            except Unavailable:
                row.status = "unknown"
                row.code = "remote_outcome_unknown"
                row.save(update_fields=["status", "code"])
                return row
            if status == 201:
                try:
                    accept(row, b, data)
                except Unavailable:
                    row.status = "unknown"
                    row.code = "remote_response_unverified"
                    row.save(update_fields=["status", "code"])
            elif status in {400, 401, 403, 404, 422}:
                reject(row, "gitlab_rejected_issue")
            else:
                row.status = "unknown"
                row.code = "remote_outcome_unknown"
                row.save(update_fields=["status", "code"])
            return row
    except DatabaseError:
        if not started:
            raise
        row.refresh_from_db()
        row.status = "unknown"
        row.code = "local_commit_unconfirmed"
        row.save(update_fields=["status", "code"])
        return row


class SettingsInput(StrictInput):
    secret_ref = serializers.CharField(max_length=100)
    enabled = serializers.BooleanField(default=True)


class IssueInput(StrictInput):
    reason = serializers.CharField(min_length=3, max_length=2000)


class TrackerSettings(APIView):
    def get(self, request, id):
        p = authorize(request.user, id)
        row = IssueTracker.objects.filter(project=p).first()
        can = has_permission(request.user, p, "repository:edit") and has_permission(
            request.user, p, "credential:write"
        )
        choices = (
            [
                {"secret_ref": k, "remote_project_id": v.get("project_id")}
                for k, v in config()["bindings"].items()
                if str(v.get("platform_project_id")) == str(p.id)
            ]
            if can
            else []
        )
        return Response(
            {
                "tracker": {
                    "id": row.id,
                    "secret_ref": row.secret_ref,
                    "enabled": row.enabled,
                    "revision": row.revision,
                }
                if row
                else None,
                "bindings": choices,
                "can_manage": can,
                "approved_instances": [
                    {"instance_id": k, "url": v["url"]}
                    for k, v in source_config()["instances"].items()
                    if v.get("organization_id") in {None, str(p.organization_id)}
                ]
                if can
                else [],
            }
        )

    def post(self, request, id):
        p = manager(request.user, id)
        data = SettingsInput(data=request.data)
        data.is_valid(raise_exception=True)
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(id=id)
            manager(request.user, id)
            old = IssueTracker.objects.filter(project=p).first()
            values = {
                **data.validated_data,
                "issued_by": request.user,
                "revision": old.revision + 1 if old else 1,
            }
            candidate = IssueTracker(project=p, **values)
            if candidate.enabled:
                b = binding(candidate)
                status, user = remote(b, "/user", global_path=True)
                if status != 200 or user.get("id") != b["bot_user_id"]:
                    raise serializers.ValidationError("Tracker bot identity mismatch")
            if candidate.enabled:
                values["credential_sha256"] = credential_digest(
                    config()["bindings"][candidate.secret_ref]
                )
            row, _ = IssueTracker.objects.update_or_create(project=p, defaults=values)
            AuditEvent.objects.create(
                project=p, actor=request.user, action="issue.tracker_configured", resource_id=row.id
            )
        return Response(
            {
                "id": row.id,
                "secret_ref": row.secret_ref,
                "enabled": row.enabled,
                "revision": row.revision,
            }
        )


class FindingIssues(APIView):
    def get(self, request, id):
        finding = get_finding(request.user, id)
        tracker = IssueTracker.objects.filter(project=finding.project).first()
        issue = (
            FindingIssue.objects.filter(tracker=tracker, finding=finding).first()
            if tracker
            else None
        )
        rows = IssueAttempt.objects.filter(finding=finding).order_by("-created_at")[:20]
        return Response(
            {
                "issue": issue_metadata(issue) if issue else None,
                "attempts": [attempt_metadata(r) for r in rows],
                "configured": bool(tracker and tracker.enabled),
                "can_manage": has_permission(request.user, finding.project, "finding:issue"),
            }
        )

    def post(self, request, id):
        data = IssueInput(data=request.data)
        data.is_valid(raise_exception=True)
        row = create_issue(
            request.user,
            id,
            request.headers.get("Idempotency-Key", ""),
            data.validated_data["reason"],
        )
        return Response(
            attempt_metadata(row),
            status=201
            if row.status == "created"
            else 202
            if row.status in {"unknown", "pending"}
            else 409,
        )


class Reconcile(APIView):
    def post(self, request, id):
        row = IssueAttempt.objects.filter(
            id=id, finding__project__in=accessible_projects(request.user)
        ).first()
        if row is None:
            raise Http404
        authorize(request.user, row.finding.project_id, "finding:issue")
        if request.data:
            raise serializers.ValidationError("No fields accepted")
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(id=row.finding.project_id)
            authorize(request.user, row.finding.project_id, "finding:issue")
            row.refresh_from_db()
            if row.status in {"unknown", "pending"}:
                reconcile(row)
        return Response(attempt_metadata(row))


class Sync(APIView):
    def post(self, request, id):
        issue = (
            FindingIssue.objects.filter(
                id=id, finding__project__in=accessible_projects(request.user)
            )
            .select_related("tracker", "finding")
            .first()
        )
        if issue is None:
            raise Http404
        authorize(request.user, issue.finding.project_id, "finding:issue")
        if request.data:
            raise serializers.ValidationError("No fields accepted")
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(id=issue.finding.project_id)
            authorize(request.user, issue.finding.project_id, "finding:issue")
            b = verify(issue.tracker)
            if not same_remote_scope(b, issue.attempt.binding):
                raise Conflict("Tracker binding changed")
            status, data = remote(b, "/issues/" + str(issue.remote_iid))
            if (
                status != 200
                or data.get("iid") != issue.remote_iid
                or data.get("state") not in {"opened", "closed"}
            ):
                raise Unavailable()
            issue.state = data["state"]
            issue.last_synced_at = timezone.now()
            issue.save(update_fields=["state", "last_synced_at"])
            AuditEvent.objects.create(
                project=issue.finding.project,
                actor=request.user,
                action="issue.synced",
                resource_id=issue.id,
            )
        return Response(issue_metadata(issue))


class CredentialInput(StrictInput):
    instance_id = serializers.CharField(max_length=100)
    remote_project_id = serializers.IntegerField(min_value=1)
    token = serializers.CharField(min_length=8, max_length=4096, trim_whitespace=False)

    def validate_token(self, value):
        if any(c in value for c in "\r\n\x00"):
            raise serializers.ValidationError("Invalid token")
        return value


class Credential(APIView):
    def post(self, request, id):
        p = manager(request.user, id)
        data = CredentialInput(data=request.data)
        data.is_valid(raise_exception=True)
        values = data.validated_data
        instances = source_config()["instances"]
        instance = instances.get(values["instance_id"])
        if not instance or instance.get("organization_id") not in {None, str(p.organization_id)}:
            raise serializers.ValidationError("Select an organization-approved GitLab instance")
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(id=id)
            manager(request.user, id)
            b = {
                "url": instance["url"].rstrip("/"),
                "project_id": values["remote_project_id"],
                "token": values["token"],
            }
            status, user = remote(b, "/user", global_path=True)
            if status != 200 or type(user.get("id")) is not int or user.get("state") != "active":
                raise serializers.ValidationError("Tracker credential identity check failed")
            status, token = remote(b, "/personal_access_tokens/self", global_path=True)
            if (
                status != 200
                or token.get("active") is not True
                or token.get("revoked") is not False
                or "api" not in token.get("scopes", [])
            ):
                raise serializers.ValidationError(
                    "Use a separate active GitLab project access token with api scope"
                )
            status, project = remote(b, "")
            if (
                status != 200
                or project.get("id") != values["remote_project_id"]
                or project.get("issues_enabled") is not True
            ):
                raise serializers.ValidationError(
                    "GitLab project must be accessible with issues enabled"
                )
            ref = "tracker-project-" + str(p.id).replace("-", "")
            path = config_path()
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            lock_path = path.with_suffix(path.suffix + ".lock")
            with lock_path.open("a") as lock:
                lock_path.chmod(0o600)
                fcntl.flock(lock, fcntl.LOCK_EX)
                saved = config()
                saved["bindings"][ref] = {
                    "platform_project_id": str(p.id),
                    "instance_id": values["instance_id"],
                    "project_id": values["remote_project_id"],
                    "bot_user_id": user["id"],
                    "token": values["token"],
                    "expires_at": token.get("expires_at"),
                }
                fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".tracker-")
                try:
                    with os.fdopen(fd, "w") as output:
                        os.fchmod(output.fileno(), 0o600)
                        json.dump(saved, output, indent=2)
                    os.replace(temporary, path)
                finally:
                    Path(temporary).unlink(missing_ok=True)
            old = IssueTracker.objects.filter(project=p).first()
            row, _ = IssueTracker.objects.update_or_create(
                project=p,
                defaults={
                    "secret_ref": ref,
                    "issued_by": request.user,
                    "revision": old.revision + 1 if old else 1,
                    "enabled": True,
                    "credential_sha256": credential_digest(saved["bindings"][ref]),
                },
            )
            AuditEvent.objects.create(
                project=p,
                actor=request.user,
                action="issue.credential_configured",
                resource_id=row.id,
            )
        return Response(
            {
                "secret_ref": ref,
                "remote_project_id": values["remote_project_id"],
                "bot_user_id": user["id"],
                "expires_at": token.get("expires_at"),
            }
        )
