"""GitLab-signed CI identities, trusted external configuration, same-project detached MRs."""

import base64
import hashlib
import json
import re
import time
import uuid
from urllib.parse import quote

import requests
from django.core.cache import cache
from django.db import transaction
from django.http import Http404
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet
from rest_framework import serializers
from rest_framework.authentication import BaseAuthentication, get_authorization_header
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import authorize, has_permission
from .ci import Principal, check_metadata, manager
from .gates import GITLAB_OIDC_POLICY, digest, evaluate, pinned_policy
from .gitlab import (
    FetchError,
    SourceUnavailable,
    allowed_ref,
    get,
    verify_pipeline,
    verify_protected_tag,
)
from .models import AuditEvent, CICheck, CITrust, Project, RepositoryConnection, SourceImport
from .project_views import StrictInput
from .repositories import verified_binding
from .services import Conflict


def audience(trust):
    return "urn:appsec:ci:" + str(trust.connection.project_id)


def trust_valid(trust):
    trust.refresh_from_db()
    trust.connection.refresh_from_db()
    trust.issued_by.refresh_from_db()
    return (
        trust.enabled
        and trust.connection_revision == trust.connection.revision
        and all(
            has_permission(trust.issued_by, trust.connection.project, a)
            for a in ("credential:write", "repository:edit", "scan:run:static", "gate:evaluate")
        )
    )


def verify_settings(trust, b):
    file, location = trust.config_path.split("@", 1)
    repo, sha = location.rsplit(":", 1)
    if (
        repo == trust.connection.repository_path
        or any(part in {"", ".", ".."} for part in (file + "/" + repo).split("/"))
        or not re.fullmatch(r"[a-f0-9]{40}", sha)
    ):
        raise FetchError("ci_trust_settings_changed")
    data = get(b, "")
    if (
        not isinstance(data, dict)
        or data.get("id") != b["project_id"]
        or data.get("ci_config_path") != trust.config_path
        or data.get("only_allow_merge_if_pipeline_succeeds") is not True
        or data.get("allow_merge_on_skipped_pipeline") is not False
        or data.get("ci_pipeline_variables_minimum_override_role") != "no_one_allowed"
    ):
        raise FetchError("ci_trust_settings_changed")


def verify_context(trust, context, identity):
    if (
        not trust_valid(trust)
        or identity.get("trust_revision") != trust.revision
        or identity.get("expires_at", 0) <= time.time()
        or identity.get("ref_type", "branch") != context.get("ref_type", "branch")
    ):
        raise FetchError("ci_trust_revoked")
    b = verified_binding(trust.connection)
    verify_settings(trust, b)
    if (
        context.get("instance_url") != b["url"]
        or context.get("remote_project_id") != b["project_id"]
    ):
        raise FetchError("ci_context_mismatch")
    pipeline = get(b, "/pipelines/" + str(context["pipeline_id"]))
    created = parse_datetime(pipeline.get("created_at", ""))
    if (
        not created
        or timezone.is_naive(created)
        or created < trust.activated_at
        or pipeline.get("id") != context["pipeline_id"]
        or pipeline.get("project_id") != b["project_id"]
        or pipeline.get("sha") != context["commit_sha"]
        or pipeline.get("source") != context["source"]
        or pipeline.get("tag") is not (context.get("ref_type") == "tag")
    ):
        raise FetchError("ci_context_mismatch")
    if context["source"] == "push":
        if context.get("ref_type") == "tag":
            verify_protected_tag(b, context)
        else:
            verify_pipeline(b, context)
    elif context["source"] == "merge_request_event":
        # Synthetic merge/train commits are not detached source evidence. Never
        # accept a source-SHA verdict for them, even when another field matches.
        if context.get("mr_mode", "detached") != "detached" or pipeline.get("ref") not in {
            context["ref"],
            "refs/merge-requests/" + str(context["mr_iid"]) + "/head",
        }:
            raise FetchError("ci_mr_mode_unsupported")
        mr = get(b, "/merge_requests/" + str(context["mr_iid"]))
        target = get(b, "/repository/branches/" + quote(context["target_ref"], safe=""))
        pipelines = get(b, "/merge_requests/" + str(context["mr_iid"]) + "/pipelines?per_page=100")
        if (
            mr.get("state") != "opened"
            or mr.get("source_project_id") != b["project_id"]
            or mr.get("target_project_id") != b["project_id"]
            or mr.get("sha") != context["commit_sha"]
            or mr.get("source_branch") != context["ref"]
            or mr.get("target_branch") != context["target_ref"]
            or target.get("name") != context["target_ref"]
            or target.get("protected") is not True
            or not isinstance(context.get("target_sha"), str)
            or not re.fullmatch(r"[a-f0-9]{40}", context["target_sha"])
            or target.get("commit", {}).get("id") != context["target_sha"]
            or not allowed_ref(context["ref"], b["allowed_refs"])
            or not allowed_ref(context["target_ref"], b["allowed_refs"])
            or not isinstance(pipelines, list)
            or not any(
                p.get("id") == context["pipeline_id"] and p.get("sha") == context["commit_sha"]
                for p in pipelines
            )
        ):
            raise FetchError("ci_mr_context_mismatch")
    else:
        raise FetchError("ci_context_mismatch")
    job = get(b, "/jobs/" + str(identity["job_id"]))
    if (
        job.get("id") != identity["job_id"]
        or job.get("name") != "appsec_gate"
        or job.get("status") != "running"
        or job.get("allow_failure") is not False
        or job.get("pipeline", {}).get("id") != context["pipeline_id"]
        or job.get("commit", {}).get("id") != context["commit_sha"]
        or job.get("runner", {}).get("id") not in trust.runner_ids
        or job.get("runner", {}).get("id") != identity["runner_id"]
    ):
        raise FetchError("ci_job_mismatch")
    return context["commit_sha"]


def keys(issuer, refresh=False):
    key = "gitlab-jwks-" + hashlib.sha256(issuer.encode()).hexdigest()
    saved = None if refresh else cache.get(key)
    if saved is None:
        try:
            with requests.Session() as session:
                session.trust_env = False
                with session.get(
                    issuer + "/oauth/discovery/keys",
                    timeout=(3, 10),
                    stream=True,
                    allow_redirects=False,
                ) as response:
                    if response.status_code != 200:
                        raise FetchError("ci_jwks_unavailable")
                    data = b""
                    for chunk in response.iter_content(8192):
                        data += chunk
                        if len(data) > 65536:
                            raise FetchError("ci_jwks_invalid")
                    saved = json.loads(data)
            if not isinstance(saved, dict) or not 1 <= len(saved.get("keys", [])) <= 10:
                raise ValueError()
            if any(k.get("kty") != "RSA" or not k.get("kid") for k in saved["keys"]):
                raise ValueError()
            cache.set(key, saved, 30)
        except (requests.RequestException, ValueError, TypeError):
            raise FetchError("ci_jwks_unavailable") from None
    return KeySet.import_key_set(saved)


def signed_identity(trust, raw):
    b = verified_binding(trust.connection)
    try:
        header = json.loads(base64.urlsafe_b64decode(raw.split(".")[0] + "==="))
        if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
            raise ValueError()
        if header.get("jku") or header.get("x5u"):
            raise ValueError()
        decoded = None
        for refresh in (False, True):
            try:
                decoded = jwt.decode(raw, keys(b["url"], refresh), algorithms=["RS256"])
                break
            except JoseError:
                if refresh:
                    raise
        claims = decoded.claims
        jwt.JWTClaimsRegistry(
            leeway=5,
            iss={"essential": True, "value": b["url"]},
            aud={"essential": True, "value": audience(trust)},
            exp={"essential": True},
            nbf={"essential": True},
            iat={"essential": True},
            sub={"essential": True},
            jti={"essential": True},
        ).validate(claims)
        if (
            claims.get("project_id") != str(b["project_id"])
            or claims.get("job_project_id") != str(b["project_id"])
            or claims.get("ref_type") not in {"branch", "tag"}
            or (claims.get("ref_type") == "tag" and claims.get("pipeline_source") != "push")
            or claims.get("pipeline_source") not in {"push", "merge_request_event"}
            or not isinstance(claims.get("sha"), str)
            or not re.fullmatch(r"[a-f0-9]{40}", claims["sha"])
            or not allowed_ref(claims.get("ref"), b["allowed_refs"])
            or claims.get("ref_path")
            != ("refs/tags/" if claims.get("ref_type") == "tag" else "refs/heads/") + claims["ref"]
            or claims["exp"] - claims["iat"] > 1800
            or claims["iat"] > time.time() + 5
            or (
                claims["pipeline_source"] == "push"
                and claims.get("ref_protected") not in {True, "true"}
            )
        ):
            raise ValueError()
        context = {
            "instance_url": b["url"],
            "remote_project_id": b["project_id"],
            "pipeline_id": int(claims["pipeline_id"]),
            "ref": claims["ref"],
            "commit_sha": claims["sha"],
            "source": claims["pipeline_source"],
        }
        if claims["ref_type"] == "tag":
            context["ref_type"] = "tag"
        identity = {
            "ref_type": claims["ref_type"],
            "job_id": int(claims["job_id"]),
            "runner_id": int(claims["runner_id"]),
            "jti_sha256": hashlib.sha256(claims["jti"].encode()).hexdigest(),
            "expires_at": claims["exp"],
            "issuer": b["url"],
            "audience": audience(trust),
            "trust_revision": trust.revision,
            "config_path": trust.config_path,
        }
        if min(context["pipeline_id"], identity["job_id"], identity["runner_id"]) < 1:
            raise ValueError()
        return context, identity
    except (JoseError, ValueError, TypeError, KeyError, AttributeError):
        raise AuthenticationFailed("Invalid GitLab job identity") from None


class TrustInput(StrictInput):
    config_path = serializers.RegexField(
        r"^[A-Za-z0-9_./-]+@[A-Za-z0-9_./-]+:[a-f0-9]{40}$", max_length=1000
    )
    runner_ids = serializers.ListField(
        child=serializers.IntegerField(min_value=1, max_value=2**63 - 1),
        min_length=1,
        max_length=20,
    )
    enabled = serializers.BooleanField(default=True)


def trust_metadata(row):
    return (
        None
        if row is None
        else {
            "id": row.id,
            "config_path": row.config_path,
            "runner_ids": row.runner_ids,
            "enabled": row.enabled,
            "revision": row.revision,
            "connection_revision": row.connection_revision,
            "audience": audience(row),
            "activated_at": row.activated_at,
            "usable": trust_valid(row),
        }
    )


class TrustSettings(APIView):
    def get(self, request, id):
        p = authorize(request.user, id)
        row = CITrust.objects.filter(connection__project=p).first()
        return Response(
            {
                "trust": trust_metadata(row),
                "can_manage": has_permission(request.user, p, "credential:write")
                and has_permission(request.user, p, "repository:edit"),
            }
        )

    def post(self, request, id):
        manager(request.user, id)
        payload = TrustInput(data=request.data)
        payload.is_valid(raise_exception=True)
        with transaction.atomic():
            Project.objects.select_for_update().get(id=id)
            manager(request.user, id)
            connection = RepositoryConnection.objects.filter(project_id=id).first()
            if not connection:
                raise serializers.ValidationError("Connect GitLab first")
            previous = CITrust.objects.filter(connection=connection).first()
            values = {
                **payload.validated_data,
                "issued_by": request.user,
                "connection_revision": connection.revision,
                "activated_at": timezone.now(),
                "revision": previous.revision + 1 if previous else 1,
            }
            row = CITrust(connection=connection, **values)
            try:
                if row.enabled:
                    verify_settings(row, verified_binding(connection))
            except FetchError:
                raise serializers.ValidationError(
                    "GitLab must use the pinned external config, require successful pipelines, reject skipped pipelines and disable pipeline variable overrides; verification requires a read_api credential with Maintainer metadata access"
                ) from None
            row, _ = CITrust.objects.update_or_create(connection=connection, defaults=values)
            AuditEvent.objects.create(
                project_id=id, actor=request.user, action="ci.trust_updated", resource_id=row.id
            )
        return Response(trust_metadata(row))


class OIDCAuthentication(BaseAuthentication):
    def authenticate_header(self, request):
        return "Bearer"

    def authenticate(self, request):
        parts = get_authorization_header(request).split()
        if len(parts) != 2 or parts[0].lower() != b"bearer" or not 100 < len(parts[1]) <= 16384:
            raise AuthenticationFailed("GitLab ID token required")
        project_id = request.parser_context["kwargs"]["id"]
        trust = (
            CITrust.objects.select_related("connection", "issued_by")
            .filter(connection__project_id=project_id)
            .first()
        )
        if not trust or not trust_valid(trust):
            raise AuthenticationFailed("CI trust unavailable")
        try:
            context, identity = signed_identity(trust, parts[1].decode("ascii"))
        except (FetchError, UnicodeError):
            raise SourceUnavailable() from None
        return Principal(), (trust, context, identity)


class OIDCView(APIView):
    authentication_classes = [OIDCAuthentication]
    permission_classes = [IsAuthenticated]


class ContextInput(StrictInput):
    instance_url = serializers.CharField(max_length=500)
    remote_project_id = serializers.IntegerField(min_value=1, max_value=2**63 - 1)
    pipeline_id = serializers.IntegerField(min_value=1, max_value=2**63 - 1)
    ref = serializers.CharField(max_length=200)
    commit_sha = serializers.RegexField(r"^[a-f0-9]{40}$")
    source = serializers.ChoiceField(choices=["push", "merge_request_event"])
    mr_iid = serializers.IntegerField(min_value=1, max_value=2**63 - 1, required=False)
    target_ref = serializers.CharField(max_length=200, required=False)
    ref_type = serializers.ChoiceField(choices=["tag"], required=False)
    mr_mode = serializers.ChoiceField(choices=["detached"], required=False)


def verified_request(request):
    trust, signed, identity = request.auth
    payload = ContextInput(data=request.data)
    payload.is_valid(raise_exception=True)
    context = payload.validated_data
    keys_to_compare = set(signed)
    if any(context.get(k) != signed[k] for k in keys_to_compare):
        raise serializers.ValidationError("Signed job context mismatch")
    mr_fields = {"mr_iid", "target_ref"} & set(context)
    if context.get("ref_type") == "tag" and context["source"] != "push":
        raise serializers.ValidationError("Tag identity requires a protected tag push")
    if (context["source"] == "merge_request_event" and len(mr_fields) != 2) or (
        context["source"] == "push" and mr_fields
    ):
        raise serializers.ValidationError("MR identity required only for merge request pipelines")
    try:
        if context["source"] == "merge_request_event":
            b = verified_binding(trust.connection)
            target = get(b, "/repository/branches/" + quote(context["target_ref"], safe=""))
            context["target_sha"] = target.get("commit", {}).get("id")
        elif "mr_mode" in context:
            raise serializers.ValidationError("MR mode requires a merge request pipeline")
        verify_context(trust, context, identity)
    except FetchError:
        raise SourceUnavailable() from None
    return trust, context, identity


class Checks(OIDCView):
    def post(self, request, id):
        trust, context, identity = verified_request(request)
        with transaction.atomic():
            Project.objects.select_for_update().get(id=id)
            if (
                not trust_valid(trust)
                or identity["trust_revision"] != trust.revision
                or identity["expires_at"] <= time.time()
            ):
                raise AuthenticationFailed("CI trust revoked")
            existing = CICheck.objects.filter(trust=trust, job_id=identity["job_id"]).first()
            if existing:
                if existing.context != context or existing.identity != identity:
                    raise Conflict()
                return Response(check_metadata(existing))
            check_id = uuid.uuid4()
            source = SourceImport.objects.create(
                project_id=id,
                connection=trust.connection,
                connection_revision=trust.connection_revision,
                created_by=trust.issued_by,
                ref=context["ref"],
                expected_sha=context["commit_sha"],
                idempotency_key="oidc-" + str(check_id),
                request_sha256=digest(context),
            )
            row = CICheck.objects.create(
                id=check_id,
                trust=trust,
                trust_revision=trust.revision,
                job_id=identity["job_id"],
                identity=identity,
                context=context,
                pipeline_id=context["pipeline_id"],
                source_import=source,
                policy=pinned_policy(GITLAB_OIDC_POLICY),
            )
            AuditEvent.objects.create(
                project_id=id,
                actor=trust.issued_by,
                action="ci.oidc_check_created",
                resource_id=row.id,
            )
        return Response(check_metadata(row), status=202)


class Check(OIDCView):
    def get(self, request, id, check_id):
        trust, signed, identity = request.auth
        with transaction.atomic():
            row = (
                CICheck.objects.select_for_update()
                .filter(id=check_id, trust=trust, job_id=identity["job_id"])
                .first()
            )
            if not row:
                raise Http404
            if row.identity != identity or any(row.context.get(k) != v for k, v in signed.items()):
                raise AuthenticationFailed("Job identity mismatch")
            try:
                validate_saved(row)
            except FetchError:
                raise SourceUnavailable() from None
            source = row.source_import
            if source.status in {"failed", "cancelled"}:
                return Response(check_metadata(row, "error", source.diagnostic_code))
            if (
                source.run_id
                and source.run.status
                in {"completed", "partial", "failed", "cancelled", "timed_out"}
                and row.gate_id is None
            ):
                row.gate = evaluate(trust.issued_by, source.run_id)
                row.save(update_fields=["gate"])
            if (
                not trust_valid(trust)
                or row.trust_revision != trust.revision
                or identity["expires_at"] <= time.time()
            ):
                raise AuthenticationFailed("CI trust revoked")
            return Response(check_metadata(row))


def validate_saved(row):
    if row.policy.sha256 != digest(row.policy.document):
        raise FetchError("ci_policy_invalid")
    trust = row.trust
    if row.trust_revision != trust.revision or row.identity.get("expires_at", 0) <= time.time():
        raise FetchError("ci_identity_expired")
    return verify_context(trust, row.context, row.identity)
