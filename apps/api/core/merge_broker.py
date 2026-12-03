"""Explicit merge admission with a Git server hook, durable attempts and no blind retries."""

import hashlib
import hmac
import json
import os
import secrets
import stat
from datetime import timedelta
from pathlib import Path
from urllib.parse import quote

import requests
from django.conf import settings
from django.core.exceptions import ObjectDoesNotExist
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import DatabaseError, transaction
from django.http import Http404
from django.utils import timezone
from rest_framework import serializers
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from . import ci_oidc, gates, gitlab, holds
from .authorization import authorize, has_permission
from .ci import manager
from .models import AuditEvent, CICheck, MergeAttempt, MergeBroker, Project
from .project_views import StrictInput
from .repositories import verified_binding
from .services import Conflict

HOOK_PATH = Path(__file__).resolve().parents[3] / "integrations/gitlab/merge_hook.py"


class Rejected(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def merge_config():
    # Loaded only by the merge service, never by source binding/fetch operations.
    path = settings.GITLAB_MERGE_CONFIG_PATH
    if not path.exists():
        return {"merge_credentials": {}}
    try:
        info = path.stat()
        if (
            info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) & 0o077
            or info.st_size > 1024 * 1024
        ):
            raise ValueError()
        data = json.loads(path.read_text())
        if not isinstance(data.get("merge_credentials"), dict):
            raise ValueError()
        return data
    except (ValueError, TypeError, OSError):
        raise gitlab.SourceUnavailable() from None


def binding(broker):
    try:
        b = verified_binding(broker.connection)
        secret = merge_config().get("merge_credentials", {})[broker.secret_ref]
        if (
            str(secret["platform_project_id"]) != str(broker.connection.project_id)
            or secret["instance_id"] != b["instance_id"]
            or secret["project_id"] != b["project_id"]
            or broker.target_ref not in secret["target_refs"]
            or secret["hook_sha256"] != hashlib.sha256(HOOK_PATH.read_bytes()).hexdigest()
            or len(secret["token"]) < 8
            or any(c in secret["token"] for c in "\r\n\x00")
            or len(secret["hook_key"]) < 40
            or type(secret["bot_user_id"]) is not int
        ):
            raise ValueError()
        return {**b, **secret, "url": b["url"]}
    except (KeyError, TypeError, ValueError, OSError, gitlab.FetchError):
        raise Rejected("broker_binding_unavailable") from None


def remote(b, path, method="GET", payload=None, global_path=False):
    url = b["url"] + "/api/v4" + ("" if global_path else "/projects/" + str(b["project_id"])) + path
    with requests.Session() as session:
        session.trust_env = False
        session.verify = os.environ.get("REQUESTS_CA_BUNDLE") or True
        with session.request(
            method,
            url,
            json=payload,
            headers={"PRIVATE-TOKEN": b["token"]},
            timeout=(3, 20),
            allow_redirects=False,
            stream=True,
        ) as response:
            raw = b""
            for chunk in response.iter_content(16384):
                raw += chunk
                if len(raw) > 2 * 1024**2:
                    raise gitlab.FetchError("remote_response_limit")
            try:
                data = json.loads(raw) if raw else {}
            except ValueError:
                raise gitlab.FetchError("remote_response_invalid") from None
            return response.status_code, data


def usable(broker):
    broker.refresh_from_db()
    broker.connection.refresh_from_db()
    broker.issued_by.refresh_from_db()
    return (
        broker.enabled
        and broker.connection_revision == broker.connection.revision
        and all(
            has_permission(broker.issued_by, broker.connection.project, a)
            for a in ("credential:write", "repository:edit", "repository:merge")
        )
    )


def check_remote(broker, b):
    if not usable(broker):
        raise Rejected("broker_disabled_or_changed")
    status, user = remote(b, "/user", global_path=True)
    if status != 200 or user.get("id") != b["bot_user_id"] or user.get("state") != "active":
        raise Rejected("broker_identity_unavailable")
    settings = gitlab.get(b, "")
    if settings.get("merge_method") != "merge" or settings.get("squash_option") != "never":
        raise Rejected("merge_method_changed")
    rule = gitlab.get(b, "/protected_branches/" + quote(broker.target_ref, safe=""))
    if (
        rule.get("name") != broker.target_ref
        or rule.get("allow_force_push") is not False
        or not rule.get("push_access_levels")
        or any(
            r.get("access_level") != 0 or r.get("deploy_key_id") for r in rule["push_access_levels"]
        )
        or not rule.get("merge_access_levels")
        or any(r.get("access_level") != 40 for r in rule["merge_access_levels"])
    ):
        raise Rejected("branch_protection_changed")


def gate_valid(gate, p, check):
    if holds.active(p.id, check.context.get("mr_iid")).exists():
        raise Rejected("security_hold")
    from .waivers import live_validity

    if not live_validity(gate.inputs):
        raise Rejected("waiver_changed")
    from .ci import gate_plan_current

    if not gate_plan_current(gate):
        raise Rejected("scanner_profile_changed")
    if ("*" in settings.TRIVY_PROJECT_IDS or str(p.id) in settings.TRIVY_PROJECT_IDS):
        from .profile import inventory_profile

        if not settings.TRIVY_PROFILE:
            raise Rejected("scanner_profile_changed")
        active_profile = inventory_profile("trivy")
        if active_profile is None:
            raise Rejected("scanner_profile_changed")
        captured = next((j for j in gate.inputs.get("jobs", []) if j["scanner"] == "trivy"), None)
        if not captured or captured.get("profile_sha256") != gates.digest(active_profile):
            raise Rejected("scanner_profile_changed")
    if gate.status != "pass":
        raise Rejected("gate_not_pass")
    if not gate.expires_at or gate.expires_at <= timezone.now():
        raise Rejected("gate_expired")
    if gate.inputs.get("security_revision", 0) != p.security_revision:
        raise Rejected("security_context_changed")
    if (
        gate.policy.document != gates.GITLAB_OIDC_POLICY
        or gate.policy.sha256 != gates.digest(gates.GITLAB_OIDC_POLICY)
        or gate.policy_id != check.policy_id
    ):
        raise Rejected("policy_changed")
    if (
        gate.input_sha256 != gates.digest(gate.inputs)
        or gate.inputs.get("ci_context") != check.context
        or gate.inputs.get("ci_identity") != check.identity
        or gate.inputs.get("source", {}).get("commit_sha") != check.context["commit_sha"]
    ):
        raise Rejected("gate_integrity_invalid")
    status, reasons, expires = gates.verdict(gate.inputs, gate.policy.document)
    if (status, reasons, expires) != (gate.status, gate.reasons, gate.expires_at):
        raise Rejected("gate_integrity_invalid")


def decide(broker, p, iid, sha=None):
    b = binding(broker)
    check_remote(broker, b)
    try:
        trust = broker.connection.citrust
    except ObjectDoesNotExist:
        raise Rejected("ci_trust_missing") from None
    if not ci_oidc.trust_valid(trust):
        raise Rejected("ci_trust_changed")
    ci_oidc.verify_settings(trust, b)
    mr = gitlab.get(b, "/merge_requests/" + str(iid))
    if (
        mr.get("target_project_id") == b["project_id"]
        and type(mr.get("source_project_id")) is int
        and mr["source_project_id"] != b["project_id"]
    ):
        raise Rejected("mr_fork_unsupported")
    if (
        mr.get("state") != "opened"
        or mr.get("source_project_id") != b["project_id"]
        or mr.get("target_project_id") != b["project_id"]
        or mr.get("target_branch") != broker.target_ref
        or mr.get("draft")
        or mr.get("work_in_progress")
    ):
        raise Rejected("mr_not_eligible")
    source = mr.get("sha")
    if not isinstance(source, str) or not gitlab.SHA.fullmatch(source) or (sha and sha != source):
        raise Rejected("source_sha_changed")
    if not gitlab.allowed_ref(mr.get("source_branch"), b["allowed_refs"]):
        raise Rejected("ref_not_allowed")
    pipeline = mr.get("head_pipeline") or {}
    pipeline_id = pipeline.get("id")
    if type(pipeline_id) is not int or pipeline_id < 1:
        raise Rejected("pipeline_not_success")
    detail = gitlab.get(b, f"/pipelines/{pipeline_id}")
    if (
        not isinstance(detail, dict)
        or detail.get("id") != pipeline_id
        or detail.get("project_id") != b["project_id"]
        or detail.get("source") != "merge_request_event"
        or detail.get("tag") is not False
    ):
        raise Rejected("mr_pipeline_unverified")
    if detail.get("ref") in {
        f"refs/merge-requests/{iid}/merge",
        f"refs/merge-requests/{iid}/train",
    }:
        raise Rejected("mr_synthetic_unsupported")
    if detail.get("ref") not in (mr.get("source_branch"), f"refs/merge-requests/{iid}/head"):
        raise Rejected("mr_pipeline_unverified")
    if (
        pipeline.get("status") != "success"
        or detail.get("status") != "success"
        or pipeline.get("sha") != source
        or detail.get("sha") != source
    ):
        raise Rejected("pipeline_not_success")
    job = gitlab.current_gate_job(b, pipeline.get("id"), source, trust.runner_ids)
    rows = (
        CICheck.objects.filter(
            job_id=job["id"],
            trust=trust,
            pipeline_id=pipeline.get("id"),
            context__mr_iid=iid,
            context__source="merge_request_event",
            context__commit_sha=source,
        )
        .select_related("gate__policy", "source_import__run__snapshot")
        .order_by("-created_at")
    )
    check = rows.first()
    if not check or not check.gate_id:
        raise Rejected("gate_missing")
    if (
        check.trust_revision != trust.revision
        or check.source_import.connection_revision != broker.connection_revision
        or check.context.get("target_ref") != broker.target_ref
        or check.context.get("ref") != mr.get("source_branch")
    ):
        raise Rejected("ci_trust_changed")
    if (
        job["runner"]["id"] != check.identity.get("runner_id")
        or check.gate.run_id != check.source_import.run_id
    ):
        raise Rejected("job_not_success")
    gate_valid(check.gate, p, check)
    branch = gitlab.get(b, "/repository/branches/" + quote(broker.target_ref, safe=""))
    target = branch.get("commit", {}).get("id")
    if not isinstance(target, str) or not gitlab.SHA.fullmatch(target):
        raise Rejected("target_unavailable")
    if check.context.get("target_sha") != target:
        raise Rejected("target_sha_changed")
    return {
        "source_sha": source,
        "target_sha": target,
        "target_ref": broker.target_ref,
        "pipeline_id": pipeline["id"],
        "gate_id": str(check.gate_id),
        "check_id": str(check.id),
        "security_revision": p.security_revision,
        "trust_revision": trust.revision,
        "policy_sha256": check.gate.policy.sha256,
        "bot_user_id": b["bot_user_id"],
    }


def attempt_metadata(row):
    return {
        "id": row.id,
        "mr_iid": row.mr_iid,
        "expected_sha": row.expected_sha,
        "status": row.status,
        "code": row.code,
        "gate_id": row.gate_id,
        "created_at": row.created_at,
        "finished_at": row.finished_at,
        "merge_commit_sha": row.permit_new_sha if row.status == "merged" else None,
    }


def reject(row, code):
    row.status = "rejected"
    row.code = code
    row.finished_at = timezone.now()
    row.save(update_fields=["status", "code", "finished_at"])
    AuditEvent.objects.create(
        project=row.project, actor=row.actor, action="merge.rejected", resource_id=row.id
    )


def reconcile(row):
    b = binding(row.broker)
    mr = gitlab.get(b, "/merge_requests/" + str(row.mr_iid))
    if (
        mr.get("state") == "merged"
        and row.permit_used_at
        and row.permit_new_sha
        and mr.get("merge_commit_sha") == row.permit_new_sha
        and mr.get("sha") == row.expected_sha
    ):
        row.status = "merged"
        row.code = "merged_reconciled"
        row.finished_at = timezone.now()
        row.save(update_fields=["status", "code", "finished_at"])
        AuditEvent.objects.create(
            project=row.project, actor=row.actor, action="merge.reconciled", resource_id=row.id
        )
    elif (
        row.deadline
        and row.deadline < timezone.now()
        and not row.permit_used_at
        and mr.get("state") == "opened"
    ):
        reject(row, "expired_without_permit")
    return row


def execute(actor, project_id, iid, sha, key):
    authorize(actor, project_id, "repository:merge")
    payload_hash = gates.digest({"mr_iid": iid, "expected_sha": sha})
    nonce = secrets.token_urlsafe(32)
    with transaction.atomic():
        p = Project.objects.select_for_update(no_key=True).get(id=project_id)
        authorize(actor, project_id, "repository:merge")
        previous = MergeAttempt.objects.filter(project=p, idempotency_key=key).first()
        if previous:
            if previous.actor_id != actor.id or previous.request_sha256 != payload_hash:
                raise Conflict()
            return (
                reconcile(previous)
                if previous.status in {"pending", "armed", "unknown"}
                else previous
            )
        if MergeAttempt.objects.filter(
            project=p, mr_iid=iid, status__in=["pending", "armed", "unknown"]
        ).exists():
            raise Conflict("Reconcile the existing merge attempt first")
        broker = MergeBroker.objects.filter(connection__project=p).first()
        if not broker:
            raise serializers.ValidationError("Merge broker is not configured")
        row = MergeAttempt.objects.create(
            project=p,
            broker=broker,
            broker_revision=broker.revision,
            actor=actor,
            mr_iid=iid,
            expected_sha=sha,
            idempotency_key=key,
            request_sha256=payload_hash,
            nonce_sha256=hashlib.sha256(nonce.encode()).hexdigest(),
        )
        AuditEvent.objects.create(
            project=p, actor=actor, action="merge.requested", resource_id=row.id
        )
        try:
            authorization = decide(broker, p, iid, sha)
        except (Rejected, gitlab.FetchError, requests.RequestException) as exc:
            reject(row, exc.code if hasattr(exc, "code") else "gitlab_unavailable")
            return row
        row.authorization = authorization
        row.gate_id = authorization["gate_id"]
        row.status = "armed"
        row.deadline = min(timezone.now() + timedelta(seconds=45), row.gate.expires_at)
        row.save(update_fields=["authorization", "gate", "status", "deadline"])
    # Project lock is the admission serialization point. Never lock MergeAttempt here:
    # the independently committed Git hook consumes that row while GitLab is called.
    started = False
    try:
        with transaction.atomic():
            p = Project.objects.select_for_update(no_key=True).get(id=project_id)
            authorize(actor, project_id, "repository:merge")
            row.refresh_from_db()
            row.broker.refresh_from_db()
            if row.status != "armed" or row.broker_revision != row.broker.revision:
                reject(row, "broker_changed")
                return row
            try:
                current = decide(row.broker, p, iid, sha)
                if current != row.authorization or row.deadline <= timezone.now():
                    raise Rejected("authorization_changed")
            except (Rejected, gitlab.FetchError, requests.RequestException) as exc:
                reject(row, exc.code if hasattr(exc, "code") else "gitlab_unavailable")
                return row
            b = binding(row.broker)
            started = True
            try:
                status, data = remote(
                    b,
                    "/merge_requests/" + str(iid) + "/merge",
                    method="PUT",
                    payload={
                        "sha": sha,
                        "auto_merge": False,
                        "squash": False,
                        "should_remove_source_branch": False,
                        "merge_commit_message": f"Merge !{iid} via AppSec\n\nAPPSEC-MERGE {row.id} {nonce}\n",
                    },
                )
            except (requests.RequestException, gitlab.FetchError):
                row.refresh_from_db()
                row.status = "unknown"
                row.code = "remote_outcome_unknown"
                row.save(update_fields=["status", "code"])
                return row
            row.refresh_from_db()
            if (
                status == 200
                and data.get("state") == "merged"
                and row.permit_used_at
                and data.get("merge_commit_sha") == row.permit_new_sha
            ):
                row.status = "merged"
                row.code = "merged"
                row.finished_at = timezone.now()
                row.save(update_fields=["status", "code", "finished_at"])
                AuditEvent.objects.create(
                    project=p, actor=actor, action="merge.completed", resource_id=row.id
                )
            elif not row.permit_used_at and status in {400, 401, 403, 405, 406, 409, 422}:
                reject(row, "gitlab_rejected_merge")
            else:
                row.status = "unknown"
                row.code = "remote_outcome_unknown"
                row.save(update_fields=["status", "code"])
            return row
    except DatabaseError:
        if not started:
            raise
        # Hook receipt is a separate durable commit. A lost local commit must not cause another PUT.
        row.refresh_from_db()
        row.status = "unknown"
        row.code = "local_commit_unconfirmed"
        row.save(update_fields=["status", "code"])
        return row


class BrokerInput(StrictInput):
    secret_ref = serializers.CharField(max_length=100)
    target_ref = serializers.CharField(max_length=200)
    enabled = serializers.BooleanField(default=True)


def broker_metadata(row):
    if not row:
        return None
    try:
        binding(row)
        ready = usable(row)
    except Rejected:
        ready = False
    return {
        "id": row.id,
        "secret_ref": row.secret_ref,
        "target_ref": row.target_ref,
        "enabled": row.enabled,
        "revision": row.revision,
        "ready": ready,
    }


class Settings(APIView):
    def get(self, request, id):
        p = authorize(request.user, id)
        can = has_permission(request.user, p, "repository:edit") and has_permission(
            request.user, p, "credential:write"
        )
        choices = (
            [
                {"secret_ref": k, "target_refs": v.get("target_refs", [])}
                for k, v in merge_config().get("merge_credentials", {}).items()
                if str(v.get("platform_project_id")) == str(id)
            ]
            if can
            else []
        )
        return Response(
            {
                "broker": broker_metadata(
                    MergeBroker.objects.filter(connection__project=p).first()
                ),
                "bindings": choices,
                "can_manage": can,
                "can_merge": has_permission(request.user, p, "repository:merge"),
            }
        )

    def post(self, request, id):
        from .models import RepositoryConnection

        manager(request.user, id)
        data = BrokerInput(data=request.data)
        data.is_valid(raise_exception=True)
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(id=id)
            manager(request.user, id)
            connection = RepositoryConnection.objects.filter(project_id=id).first()
            if connection is None:
                raise serializers.ValidationError("Configure the repository first")
            old = MergeBroker.objects.filter(connection=connection).first()
            values = {
                **data.validated_data,
                "issued_by": request.user,
                "connection_revision": connection.revision,
                "revision": old.revision + 1 if old else 1,
            }
            row = MergeBroker(connection=connection, **values)
            if data.validated_data["enabled"]:
                try:
                    b = binding(row)
                except Rejected as exc:
                    raise serializers.ValidationError(exc.code) from None
                status, user = remote(b, "/user", global_path=True)
                if status != 200 or user.get("id") != b["bot_user_id"]:
                    raise serializers.ValidationError("Merge credential identity mismatch")
            row, _ = MergeBroker.objects.update_or_create(connection=connection, defaults=values)
            AuditEvent.objects.create(
                project_id=id, actor=request.user, action="merge.broker_updated", resource_id=row.id
            )
        return Response(broker_metadata(row))


class MergeInput(StrictInput):
    expected_sha = serializers.RegexField(r"^[a-f0-9]{40}$")


class MergeRequests(APIView):
    def get(self, request, id):
        authorize(request.user, id, "gate:read")
        broker = MergeBroker.objects.filter(connection__project_id=id).first()
        if not broker:
            return Response({"results": []})
        try:
            b = binding(broker)
        except Rejected:
            raise gitlab.SourceUnavailable() from None
        rows = gitlab.get(b, "/merge_requests?state=opened&per_page=20")
        return Response(
            {
                "results": [
                    {
                        k: r.get(k)
                        for k in [
                            "iid",
                            "title",
                            "sha",
                            "source_branch",
                            "target_branch",
                            "web_url",
                        ]
                    }
                    for r in rows
                ]
            }
        )


class Decision(APIView):
    def get(self, request, id, iid):
        p = authorize(request.user, id, "gate:read")
        broker = MergeBroker.objects.filter(connection__project=p).first()
        code = "broker_not_configured"
        decision = {}
        if broker:
            try:
                decision = decide(broker, p, iid)
                code = "allowed"
            except (Rejected, gitlab.FetchError, requests.RequestException) as exc:
                code = exc.code if hasattr(exc, "code") else "gitlab_unavailable"
        return Response(
            {
                "allowed": code == "allowed",
                "code": code,
                "decision": decision,
                "checked_at": timezone.now(),
            }
        )


class Merge(APIView):
    def post(self, request, id, iid):
        authorize(request.user, id, "repository:merge")
        data = MergeInput(data=request.data)
        data.is_valid(raise_exception=True)
        key = request.headers.get("Idempotency-Key", "")
        if not key or len(key) > 128:
            raise serializers.ValidationError("Idempotency-Key required (max 128)")
        row = execute(request.user, id, iid, data.validated_data["expected_sha"], key)
        return Response(
            attempt_metadata(row),
            status=200
            if row.status == "merged"
            else 202
            if row.status in {"armed", "unknown", "pending"}
            else 409,
        )


class Attempts(APIView):
    def get(self, request, id):
        authorize(request.user, id, "gate:read")
        return Response(
            {
                "results": [
                    attempt_metadata(r)
                    for r in MergeAttempt.objects.filter(project_id=id).order_by("-created_at")[:30]
                ]
            }
        )


class Reconcile(APIView):
    def post(self, request, id, attempt_id):
        authorize(request.user, id, "repository:merge")
        if request.data:
            raise serializers.ValidationError("No fields accepted")
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(id=id)
            authorize(request.user, id, "repository:merge")
            row = MergeAttempt.objects.filter(id=attempt_id, project_id=id).first()
            if row is None:
                raise Http404
            if row.status in {"pending", "armed", "unknown"}:
                reconcile(row)
        return Response(attempt_metadata(row))


class Permit(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        raw = request.body
        if len(raw) > 8192:
            raise PermissionDenied("Invalid permit")
        try:
            body = json.loads(raw)
            row = MergeAttempt.objects.select_related("broker__connection", "gate__policy").get(
                id=body["attempt_id"]
            )
            b = binding(row.broker)
            expected = hmac.new(b["hook_key"].encode(), raw, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(
                expected, request.headers.get("X-AppSec-Hook-Signature", "")
            ):
                raise ValueError()
            if not hmac.compare_digest(
                row.nonce_sha256, hashlib.sha256(body["nonce"].encode()).hexdigest()
            ):
                raise ValueError()
            if (
                body.get("project_id") != str(row.project_id)
                or body.get("gl_repository") != "project-" + str(b["project_id"])
                or body.get("gl_id") != "user-" + str(b["bot_user_id"])
                or body.get("protocol") != "web"
                or body.get("ref") != "refs/heads/" + row.broker.target_ref
                or body.get("old_sha") != row.authorization["target_sha"]
                or body.get("parents") != [row.authorization["target_sha"], row.expected_sha]
                or not gitlab.SHA.fullmatch(body.get("new_sha", ""))
            ):
                raise ValueError()
        except (
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            DjangoValidationError,
            MergeAttempt.DoesNotExist,
            Rejected,
        ):
            raise PermissionDenied("Invalid permit") from None
        # No Project lock: the broker owns it across the GitLab request. Hook commits its
        # receipt independently, enabling reconciliation after a lost HTTP/DB commit.
        with transaction.atomic():
            row = (
                MergeAttempt.objects.select_for_update(of=("self",))
                .select_related("gate__policy")
                .get(id=row.id)
            )
            if row.status != "armed" or not row.deadline or row.deadline <= timezone.now():
                raise PermissionDenied("Permit expired")
            p = Project.objects.get(id=row.project_id)
            check = CICheck.objects.select_related("policy").get(id=row.authorization["check_id"])
            try:
                if row.broker_revision != row.broker.revision or not usable(row.broker):
                    raise Rejected("broker_changed")
                gate_valid(row.gate, p, check)
            except Rejected:
                raise PermissionDenied("Merge no longer authorized") from None
            if row.permit_new_sha and row.permit_new_sha != body["new_sha"]:
                raise PermissionDenied("Permit already consumed")
            if not row.permit_used_at:
                row.permit_new_sha = body["new_sha"]
                row.permit_used_at = timezone.now()
                row.save(update_fields=["permit_new_sha", "permit_used_at"])
                AuditEvent.objects.create(
                    project=p, actor=row.actor, action="merge.hook_authorized", resource_id=row.id
                )
        return Response({"allow": True})
