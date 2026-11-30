"""Durable, runner-executed onboarding with revision-bound review and execution."""

import ipaddress
import json
import re
import ssl
from datetime import timedelta
from urllib.parse import urlsplit

from django.core import signing
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import transaction
from django.http import Http404
from django.utils import timezone
from rest_framework import serializers
from rest_framework.exceptions import AuthenticationFailed, PermissionDenied
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from . import dast, runner_pools
from .authorization import accessible_projects, authorize, has_permission, is_system_admin
from .dast_models import DastRun, DastTarget
from .environment_models import (
    Environment,
    EnvironmentOperation,
    EnvironmentSettings,
    EnvironmentTemplate,
)
from .gates import digest
from .models import (
    AuditEvent,
    OrganizationMembership,
    Project,
    RepositoryConnection,
    SourceSnapshot,
)
from .runner_identities import authenticate, usable
from .runner_models import RunnerIdentity, RunnerPool
from .services import Conflict

MODES = {"baseline", "healthcheck", "scenario", "active", "workflow"}
IMAGE = re.compile(r"^(?:[A-Za-z0-9][A-Za-z0-9./:_-]*@)?sha256:[a-f0-9]{64}$")
CHECK_KINDS = {"network", "dns", "application", "tls", "auth", "scanners"}
CHECK_CODES = {
    "network_ready",
    "network_provision_failed",
    "image_unavailable",
    "network_boundary_changed",
    "dns_ready",
    "dns_failed",
    "destination_not_allowed",
    "application_ready",
    "application_unreachable",
    "tls_verified",
    "tls_not_applicable",
    "tls_failed",
    "auth_verified",
    "auth_not_required",
    "auth_failed",
    "auth_workflow_failed",
    "auth_identity_mismatch",
    "auth_token_missing",
    "auth_refresh_exhausted",
    "scanners_ready",
    "scanner_unavailable",
    "configuration_invalid",
    "not_run",
    "source_digest_mismatch",
    "source_archive_invalid",
    "build_profile_invalid",
    "build_workdir_missing",
    "build_stack_ambiguous",
    "build_stack_unsupported",
    "source_build_failed",
    "deployment_probe_failed",
    "deployment_evidence_rejected",
    "deployment_changed",
    "deployment_expired",
}
ACTIVE = ["queued", "running"]


def admin(user, project):
    return bool(
        user.is_authenticated
        and user.is_active
        and (
            user.is_superuser
            or OrganizationMembership.objects.filter(
                user=user, organization=project.organization, role="owner"
            ).exists()
        )
    )


def require_admin(user, project):
    if not admin(user, project):
        raise PermissionDenied("Organization administrator required")


def audit(project, user, action, resource):
    AuditEvent.objects.create(project=project, actor=user, action=action, resource_id=resource)


def reason(data):
    if not isinstance(data, dict):
        raise serializers.ValidationError("JSON object required")
    value = data.get("reason")
    if not isinstance(value, str) or not 3 <= len(value.strip()) <= 2000:
        raise serializers.ValidationError("A reason between 3 and 2000 characters is required")
    return value.strip()


def settings_value(project):
    return EnvironmentSettings.objects.filter(
        project=project, simplified_local_approval=True
    ).exists()


def auth_source(template):
    ref = template.configuration.get("auth_binding_ref", "")
    if not ref:
        return {}
    source = dast.config()["networks"].get(ref, {})
    if str(source.get("project_id")) != str(template.project_id):
        raise serializers.ValidationError("Credential binding unavailable for this project")
    return source.get("auth", {})


def resolved_template(env):
    data = {k: v for k, v in env.template.configuration.items() if k != "auth_binding_ref"}
    return {**data, "mode": env.template.mode, "auth": auth_source(env.template)}


def configuration_digest(env):
    # Secret values only affect the private fingerprint, never response metadata.
    return digest(
        {
            "template": resolved_template(env),
            "configuration": env.configuration,
            "runner": str(env.runner_id),
            "runner_revision": env.runner.revision if env.runner_id else None,
            **({"pool": str(env.pool_id)} if env.pool_id else {}),
            "origin": env.target.origin,
            "auth_ref": env.target.auth_ref,
            "openapi": env.target.openapi,
        }
    )


def names(env):
    suffix = env.target_id.hex
    return {
        "network": "appsec-dast-env-" + suffix,
        "target_container": "appsec-env-" + suffix,
        "gateway_egress_network": "appsec-env-egress-" + suffix,
    }


def runtime_binding(env, *, require_verified=True):
    if require_verified and not verified(env):
        raise serializers.ValidationError(
            "Environment requires a successful connection check for its current revision"
        )
    template = resolved_template(env)
    result = {
        **template,
        **env.runtime_binding,
        "project_id": str(env.target.project_id),
        "origin": env.target.origin,
        "isolation": "internal-single-target"
        if env.template.mode == "local_docker"
        else "controlled-origin-gateway",
        "scanners": template["scanners"],
        "auth": template["auth"],
        "allowed_modes": env.configuration["allowed_modes"],
        "tls_ca_pem": template.get("tls_ca_pem", ""),
        "environment_revision": env.target.revision,
        "runtime_image": template["runtime_image"],
        **(
            {
                "application_image": env.configuration["application"].get("image")
                or env.build_evidence.get("image_id")
            }
            if env.template.mode == "local_docker"
            and (
                env.configuration["application"].get("image") or env.build_evidence.get("image_id")
            )
            else {}
        ),
    }
    if env.configuration.get("deployment"):
        result["deployment"] = env.configuration["deployment"]
    if env.build_evidence.get("commit_sha") and env.build_evidence.get("repository"):
        result["deployment"] = {
            key: env.build_evidence[key] for key in ["repository", "commit_sha", "image_id"]
        }
    if env.template.mode == "existing":
        from .deployment_attestations import binding_data, current

        attestation = current(env)
        if attestation is not None:
            result["deployment_attestation"] = binding_data(attestation)
            result["deployment_probe"] = env.template.configuration["deployment_probe"]
    if env.configuration.get("ci_enabled"):
        result.update(
            ci_baseline=True,
            ci_target_id=str(env.target_id),
            ci_scan_mode=env.configuration["ci_mode"],
            ci_scanners=env.configuration["ci_scanners"],
        )
    return result


def verified(env):
    if env.pool_id or env.configuration.get("project_runners"):
        receipt = env.operations.filter(status="completed", kind__in=["check", "provision"], target_revision=env.target.revision).select_related("runner__created_by", "runner__project").order_by("-finished_at").first()
        if not receipt or not receipt.runner_id or not runner_pools.environment_worker(env, receipt.runner) or receipt.runner_revision != receipt.runner.revision:
            return False
    return bool(
        env.verified_revision == env.target.revision
        and env.runtime_binding
        and (env.pool_id is not None or env.configuration.get("project_runners") or usable(env.runner))
        and env.verified_configuration_sha256 == configuration_digest(env)
    )


def is_ready(target):
    env = (
        Environment.objects.select_related(
            "target", "runner__created_by", "runner__project", "template", "target__project"
        )
        .filter(target=target)
        .first()
    )
    if env is None:
        return None
    actor = target.approved_by
    administrative = bool(
        actor and is_system_admin(actor) and env.administrative_approval_revision == target.revision
    )
    approver_valid = actor and (
        administrative
        or (
            has_permission(actor, target.project, "target:approve")
            and actor.id not in {target.created_by_id, target.last_modified_by_id}
        )
        or (
            env.template.mode == "local_docker"
            and settings_value(target.project)
            and admin(actor, target.project)
        )
    )
    return bool(target.enabled and env.state == "ready" and approver_valid and verified(env))


def scope_approved(env):
    t = env.target
    actor = t.approved_by
    return bool(
        t.enabled
        and actor
        and actor.is_active
        and (
            (is_system_admin(actor) and env.administrative_approval_revision == t.revision)
            or (
                has_permission(actor, t.project, "target:approve")
                and actor.id not in {t.created_by_id, t.last_modified_by_id}
            )
        )
    )


def invalidate(target):
    Environment.objects.filter(target=target).update(
        state="draft",
        verified_revision=None,
        verified_at=None,
        verified_configuration_sha256="",
        checks=[],
    )
    env = Environment.objects.filter(target=target).select_related("template").first()
    if env and env.template.mode == "existing":
        record_review(env, target.last_modified_by or target.created_by, "requested")


def operation_data(row):
    return {
        "id": str(row.id),
        "kind": row.kind,
        "status": row.status,
        "target_revision": row.target_revision,
        "runner_id": str(row.runner_id) if row.runner_id else None,
        "created_by": row.created_by.username,
        "created_at": row.created_at,
        "finished_at": row.finished_at,
        "checks": row.checks,
        "build_evidence": row.build_evidence,
    }


def expire(project):
    EnvironmentOperation.objects.filter(
        environment__target__project=project, status="running", deadline__lt=timezone.now()
    ).update(status="timed_out", finished_at=timezone.now())


def effective_state(env):
    if env.state == "rejected":
        return "rejected"
    if not verified(env):
        return "pending" if env.template.mode == "existing" and not scope_approved(env) else "draft"
    if env.state == "ready" and not is_ready(env.target):
        return "pending"
    return env.state


def environment_data(env):
    t = env.target
    state = effective_state(env)
    from .deployment_attestations import current
    from .deployment_attestations import data as attestation_data

    proof = current(env)
    return {
        "id": str(t.id),
        "target_id": str(t.id),
        "name": t.name,
        "origin": t.origin,
        "mode": env.template.mode,
        "scope_approved": scope_approved(env),
        "state": state,
        "revision": t.revision,
        "runner_id": str(env.runner_id) if env.runner_id else None,
        "pool_id": str(env.pool_id) if env.pool_id else None,
        "pool_name": env.pool.name if env.pool_id else None,
        "template_id": str(env.template_id),
        "auth_ref": t.auth_ref,
        "max_rps": t.max_rps,
        "openapi": t.openapi,
        **env.configuration,
        "created_by": t.created_by.username,
        "created_at": t.created_at,
        "approved_by": t.approved_by.username if t.approved_by_id else None,
        "approved_at": t.approved_at,
        "approval_reason": t.approval_reason,
        "verified_at": env.verified_at,
        "verified_revision": env.verified_revision,
        "administrative_approval": env.administrative_approval_revision == t.revision,
        "review_history": env.review_history,
        "review_requested": review_requested(env),
        "checks": env.checks,
        "build_evidence": env.build_evidence,
        "deployment_attestation": attestation_data(proof, env) if proof else None,
        "operations": [
            operation_data(op)
            for op in env.operations.select_related("created_by").order_by("-created_at")[:20]
        ],
    }


def review_requested(env):
    return bool(
        env.review_history
        and env.review_history[-1]["revision"] == env.target.revision
        and env.review_history[-1]["decision"] == "requested"
    )


def record_review(env, user, decision, why=""):
    env.review_history.append(
        {
            "revision": env.target.revision,
            "decision": decision,
            "actor": user.username,
            "at": timezone.now().isoformat(),
            "reason": why,
            "origin": env.target.origin,
        }
    )
    env.save(update_fields=["review_history"])


class ReviewRequests(APIView):
    def get(self, request):
        results = []
        for env in Environment.objects.filter(
            target__project__in=accessible_projects(request.user)
        ).select_related("target__project", "target__created_by", "runner", "template"):
            t = env.target
            if not has_permission(request.user, t.project, "target:approve"):
                continue
            if request.user.id in {t.created_by_id, t.last_modified_by_id}:
                continue
            if not review_requested(env) and env.state != "pending":
                continue
            results.append(
                {
                    "id": str(t.id),
                    "project_id": str(t.project_id),
                    "project": t.project.name,
                    "name": t.name,
                    "origin": t.origin,
                    "revision": t.revision,
                    "created_by": t.created_by.username,
                    "state": effective_state(env),
                }
            )
        from .environment_models import EnvironmentRequest

        for row in (
            EnvironmentRequest.objects.filter(
                project__in=accessible_projects(request.user), status="pending"
            )
            .exclude(created_by=request.user)
            .select_related("project", "created_by")
        ):
            if has_permission(request.user, row.project, "target:approve"):
                results.append(
                    {
                        "id": str(row.id),
                        "project_id": str(row.project_id),
                        "project": row.project.name,
                        "name": row.configuration["name"],
                        "origin": row.configuration["origin"],
                        "revision": row.revision,
                        "created_by": row.created_by.username,
                        "state": "awaiting_assignment",
                    }
                )
        return Response({"results": results, "count": len(results)})


def get_env(user, project_id, target_id, action="project:read", lock=False):
    project = authorize(user, project_id, action)
    if lock:
        Project.objects.select_for_update(no_key=True).get(pk=project.id)
    env = (
        Environment.objects.select_related(
            "target__project",
            "target__created_by",
            "target__approved_by",
            "runner__created_by",
            "runner__project",
            "template",
        )
        .filter(target_id=target_id, target__project=project)
        .first()
    )
    if env is None:
        raise Http404
    return env


def auth_metadata(profiles):
    return [
        {"ref": ref, "type": p.get("type", ""), "has_username": bool(p.get("username"))}
        for ref, p in profiles.items()
    ]


def template_data(t):
    return {
        "id": str(t.id),
        "name": t.name,
        "mode": t.mode,
        "configuration": t.configuration,
        "scanners": list(t.configuration["scanners"]),
        "allowed_modes": t.configuration.get("allowed_modes", sorted(MODES)),
        "auth_profiles": auth_metadata(auth_source(t)),
        "created_by": t.created_by.username,
        "created_at": t.created_at,
        "reason": t.reason,
    }


class Catalog(APIView):
    def get(self, request, id):
        p = authorize(request.user, id)
        manage = has_permission(request.user, p, "target:edit")
        operator = []
        if admin(request.user, p):
            for ref, b in dast.config()["networks"].items():
                if str(b.get("project_id")) == str(p.id):
                    operator.append(
                        {
                            "ref": ref,
                            "auth_profiles": auth_metadata(b.get("auth", {})),
                            "scanners": b.get("scanners", {}),
                            "runtime_image": b.get("runtime_image", ""),
                            "tls_ca_pem": b.get("tls_ca_pem", ""),
                        }
                    )
        return Response(
            {
                "templates": [
                    template_data(t)
                    for t in EnvironmentTemplate.objects.filter(project=p)
                    .select_related("created_by")
                    .order_by("-created_at")
                ],
                "runners": [
                    {"id": str(r.id), "name": r.name, "scanners": r.scanners, "usable": usable(r)}
                    for r in RunnerIdentity.objects.filter(project=p, pool__isnull=True).select_related(
                        "created_by", "project"
                    )
                    if usable(r)
                ],
                "pools": [runner_pools.pool_data(pool, p) for pool in RunnerPool.objects.all() if runner_pools.permits(pool, p.id)],
                "operator_bindings": operator,
                "snapshots": [
                    {
                        "id": str(row.id),
                        "archive_sha256": row.archive_sha256,
                        "commit_sha": row.origin.get("commit_sha", ""),
                        "repository": row.origin.get("web_url", ""),
                        "ref": row.origin.get("ref", ""),
                        "created_at": row.created_at,
                    }
                    for row in SourceSnapshot.objects.filter(project=p).order_by("-created_at")[
                        :100
                    ]
                ]
                if has_permission(request.user, p, "source:read")
                else [],
                "can_manage": manage,
                "can_approve": has_permission(request.user, p, "target:approve"),
                "can_admin_approve": is_system_admin(request.user),
                "can_manage_catalog": admin(request.user, p),
                "can_simplify_local": admin(request.user, p) and settings_value(p),
            }
        )


def validate_template(p, data):
    if (
        not isinstance(data, dict)
        or set(data) - {"name", "mode", "configuration", "reason"}
        or not isinstance(data.get("mode"), str)
        or data.get("mode") not in {"local_docker", "existing"}
        or not isinstance(data.get("name"), str)
        or not 1 <= len(data["name"].strip()) <= 200
    ):
        raise serializers.ValidationError("Invalid environment template")
    why = reason(data)
    cfg = data.get("configuration")
    if not isinstance(cfg, dict) or set(cfg) - {
        "runtime_image",
        "allowed_cidrs",
        "allowed_images",
        "scanners",
        "auth_binding_ref",
        "tls_ca_pem",
        "allowed_modes",
        "build_profiles",
        "deployment_probe",
    }:
        raise serializers.ValidationError("Invalid template configuration")
    if not isinstance(cfg.get("runtime_image"), str) or not IMAGE.fullmatch(cfg["runtime_image"]):
        raise serializers.ValidationError("Pin the runtime image by sha256 digest")
    cidrs = cfg.get("allowed_cidrs", [])
    images = cfg.get("allowed_images", [])
    try:
        if not isinstance(cidrs, list) or len(cidrs) > 100:
            raise ValueError()
        for cidr in cidrs:
            if not isinstance(cidr, str):
                raise ValueError()
            net = ipaddress.ip_network(cidr, strict=True)
            if net.prefixlen == 0 or net.is_multicast or net.is_unspecified:
                raise ValueError()
        if (
            not isinstance(images, list)
            or len(images) > 100
            or any(not isinstance(i, str) or not IMAGE.fullmatch(i) for i in images)
        ):
            raise ValueError()
    except (ValueError, TypeError):
        raise serializers.ValidationError(
            "Explicit valid destination CIDRs and pinned images required"
        ) from None
    if "build_profiles" in cfg:
        from .environment_builds import validate_profiles

        cfg = {**cfg, "build_profiles": validate_profiles(cfg["build_profiles"])}
        if data["mode"] != "local_docker":
            raise serializers.ValidationError(
                "Source builds are only supported by local Docker templates"
            )
    if "deployment_probe" in cfg:
        from .deployment_attestations import validate_probe

        if data["mode"] != "existing":
            raise serializers.ValidationError("Deployment probes are for existing environments")
        cfg = {**cfg, "deployment_probe": validate_probe(p, cfg["deployment_probe"])}
    if (data["mode"] == "existing" and not cidrs) or (
        data["mode"] == "local_docker" and not images and not cfg.get("build_profiles")
    ):
        raise serializers.ValidationError(
            "Existing environments need allowed CIDRs; local environments need allowed images"
        )
    cfg = {**cfg, "allowed_cidrs": cidrs, "allowed_images": images}
    ref = cfg.get("auth_binding_ref", "")
    if not isinstance(ref, str) or len(ref) > 100:
        raise serializers.ValidationError("Invalid auth binding reference")
    source = dast.config()["networks"].get(ref, {}) if ref else {}
    if ref and str(source.get("project_id")) != str(p.id):
        raise serializers.ValidationError("Unknown project auth binding")
    cfg.setdefault("scanners", source.get("scanners", {}))
    profiles = cfg["scanners"]
    if not isinstance(profiles, dict) or not profiles or not set(profiles) <= dast.SCANNERS:
        raise serializers.ValidationError("Select available pinned scanner profiles")
    for name, profile in profiles.items():
        for profile in [
            profile,
            *([profile["active"]] if isinstance(profile, dict) and "active" in profile else []),
        ]:
            if (
                not isinstance(profile, dict)
                or not isinstance(profile.get("image"), str)
                or not IMAGE.fullmatch(profile["image"])
                or profile.get("license_reviewed") is not True
            ):
                raise serializers.ValidationError(
                    "All scanner profiles require pinned reviewed images"
                )
    modes = cfg.get("allowed_modes", sorted(MODES))
    if (
        not isinstance(modes, list)
        or not modes
        or any(not isinstance(m, str) for m in modes)
        or not set(modes) <= MODES
    ):
        raise serializers.ValidationError("Invalid scan modes")
    cfg["allowed_modes"] = modes
    ca = cfg.get("tls_ca_pem", "")
    if not isinstance(ca, str) or len(ca) > 16384 or "PRIVATE KEY" in ca:
        raise serializers.ValidationError("Invalid TLS trust certificate")
    if ca:
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=ca)
        except (ValueError, ssl.SSLError):
            raise serializers.ValidationError("Invalid TLS trust certificate") from None
    if len(json.dumps(cfg)) > 128 * 1024:
        raise serializers.ValidationError("Template too large")
    return cfg, why


class Templates(APIView):
    def post(self, request, id):
        p = authorize(request.user, id)
        require_admin(request.user, p)
        cfg, why = validate_template(p, request.data)
        with transaction.atomic():
            row = EnvironmentTemplate.objects.create(
                project=p,
                name=request.data["name"].strip(),
                mode=request.data["mode"],
                configuration=cfg,
                created_by=request.user,
                reason=why,
            )
            audit(p, request.user, "environment.template_created", row.id)
        return Response(template_data(row), status=201)


class Settings(APIView):
    def get(self, request, id):
        p = authorize(request.user, id)
        require_admin(request.user, p)
        return Response({"simplified_local_approval": settings_value(p)})

    def put(self, request, id):
        p = authorize(request.user, id)
        require_admin(request.user, p)
        if (
            not isinstance(request.data, dict)
            or set(request.data) != {"simplified_local_approval", "reason"}
            or type(request.data["simplified_local_approval"]) is not bool
        ):
            raise serializers.ValidationError("Explicit boolean setting and reason required")
        reason(request.data)
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(pk=p.id)
            EnvironmentSettings.objects.update_or_create(
                project=p,
                defaults={"simplified_local_approval": request.data["simplified_local_approval"]},
            )
            audit(
                p,
                request.user,
                "environment.local_approval_enabled"
                if request.data["simplified_local_approval"]
                else "environment.local_approval_disabled",
                p.id,
            )
        return Response({"simplified_local_approval": settings_value(p)})


def parse_environment(p, data, existing=None):
    allowed = {
        "name",
        "origin",
        "runner_id",
        "project_runners",
        "scan_options",
        "pool_id",
        "template_id",
        "auth_ref",
        "max_rps",
        "openapi",
        "openapi_yaml",
        "postman",
        "environment",
        "allowed_modes",
        "application",
        "ci_enabled",
        "ci_mode",
        "ci_scanners",
        "deployment",
        "revision",
        "reason",
    }
    if not isinstance(data, dict) or set(data) - allowed:
        raise serializers.ValidationError("Unexpected environment fields")
    if sum(key in data for key in ["openapi", "openapi_yaml", "postman"]) > 1:
        raise serializers.ValidationError("Supply one API specification")
    input_spec = {
        key: data[key]
        for key in ["openapi", "openapi_yaml", "postman", "environment"]
        if key in data
    }
    if "environment" in data and "postman" not in data:
        raise serializers.ValidationError("Postman environment requires a collection")
    if existing:
        base = {
            "name": existing.target.name,
            "origin": existing.target.origin,
            "runner_id": str(existing.runner_id) if existing.runner_id else "",
            "pool_id": str(existing.pool_id) if existing.pool_id else "",
            "template_id": str(existing.template_id),
            "auth_ref": existing.target.auth_ref,
            "max_rps": existing.target.max_rps,
            "openapi": existing.target.openapi,
            **existing.configuration,
        }
        data = {**base, **data}
    name = data.get("name")
    origin = data.get("origin")
    if (
        not isinstance(name, str)
        or not 1 <= len(name.strip()) <= 200
        or not isinstance(origin, str)
        or len(origin) > 500
    ):
        raise serializers.ValidationError("Name and origin required")
    try:
        u = urlsplit(origin)
        if (
            u.scheme not in {"http", "https"}
            or not u.hostname
            or u.username
            or u.password
            or u.query
            or u.fragment
            or u.path not in {"", "/"}
            or not 1 <= (u.port or (443 if u.scheme == "https" else 80)) <= 65535
        ):
            raise ValueError()
        u.hostname.encode("ascii")
    except (ValueError, UnicodeError):
        raise serializers.ValidationError(
            "Enter an HTTP(S) origin without credentials, paths or query strings"
        ) from None
    origin = origin.rstrip("/")
    try:
        template = EnvironmentTemplate.objects.get(id=data.get("template_id"), project=p)
        runner = None
        pool = None
        if data.get("project_runners") is True:
            if template.mode != "existing" or data.get("pool_id") or data.get("runner_id"):
                raise serializers.ValidationError("Automatic project routing requires an existing target and no pinned runner")
        elif data.get("pool_id"):
            pool = RunnerPool.objects.get(pk=data["pool_id"])
            if template.mode != "existing" or not runner_pools.permits(pool, p.id) or not pool.templates.filter(pk=template.id).exists():
                raise serializers.ValidationError("Пул не разрешён для этого проекта и сетевой политики")
            if data.get("runner_id"):
                raise serializers.ValidationError("Выберите пул или конкретного исполнителя")
        else:
            runner = RunnerIdentity.objects.select_related("created_by", "project").get(
                id=data.get("runner_id"), project=p, pool__isnull=True
            )
    except (
        DjangoValidationError,
        EnvironmentTemplate.DoesNotExist,
        RunnerIdentity.DoesNotExist,
        RunnerPool.DoesNotExist,
        ValueError,
        TypeError,
        serializers.ValidationError,
    ):
        raise serializers.ValidationError(
            "Select a project template and registered runner"
        ) from None
    if not pool and not data.get("project_runners") and (not usable(runner) or not set(template.configuration["scanners"]) <= set(runner.scanners)):
        raise serializers.ValidationError("Selected runner must support every selected scanner")
    modes = data.get("allowed_modes", ["baseline", "healthcheck"])
    if (
        not isinstance(modes, list)
        or not modes
        or len(modes) > 5
        or any(not isinstance(m, str) for m in modes)
        or not set(modes) <= set(template.configuration["allowed_modes"])
    ):
        raise serializers.ValidationError("Select supported scan modes")
    app = data.get("application", {})
    if not isinstance(app, dict) or set(app) - {
        "image",
        "port",
        "health_path",
        "source_snapshot_id",
        "build_profile",
    }:
        raise serializers.ValidationError("Invalid application configuration")
    if template.mode == "local_docker" and "source_snapshot_id" in app:
        from .environment_builds import validate_application

        app = validate_application(p, template, app)
        if origin != f"{u.scheme}://appsec-target:{app['port']}":
            raise serializers.ValidationError(
                "Source deployment origin must match its appsec-target port"
            )
    elif template.mode == "local_docker":
        if (
            app.get("image") not in template.configuration["allowed_images"]
            or type(app.get("port")) is not int
            or not 1 <= app["port"] <= 65535
            or origin != f"{u.scheme}://appsec-target:{app['port']}"
        ):
            raise serializers.ValidationError(
                "Select an approved pinned image and matching appsec-target port"
            )
        app = {**app, "health_path": app.get("health_path", "/")}
        if (
            not isinstance(app["health_path"], str)
            or not app["health_path"].startswith("/")
            or app["health_path"].startswith("//")
            or len(app["health_path"]) > 1000
            or any(c in app["health_path"] for c in ["\r", "\n", "#"])
        ):
            raise serializers.ValidationError("Invalid application health path")
    elif app:
        raise serializers.ValidationError(
            "Existing environments do not provision an application image"
        )
    auth = data.get("auth_ref", "")
    if not isinstance(auth, str) or len(auth) > 100 or (auth and auth not in auth_source(template)):
        raise serializers.ValidationError("Unknown authentication reference")
    rps = data.get("max_rps", 5)
    if type(rps) is not int or not 1 <= rps <= 25:
        raise serializers.ValidationError("Rate limit must be between 1 and 25")
    raw_spec = data.get("openapi", {})
    if "openapi_yaml" in input_spec:
        from .openapi_yaml import parse_openapi_yaml

        raw_spec = parse_openapi_yaml(input_spec["openapi_yaml"])
    elif "postman" in input_spec:
        from .postman import convert

        raw_spec = convert(input_spec["postman"], input_spec.get("environment", {}), origin)
    spec = dast.validate_openapi(raw_spec, origin)
    if "project_runners" in data and type(data["project_runners"]) is not bool:
        raise serializers.ValidationError("project_runners must be boolean")
    from .dast_scan_options import check_profiles
    from .dast_scan_options import validate as validate_scan_options
    scan_options = validate_scan_options(data.get("scan_options", {}), template.configuration["scanners"])
    check_profiles(scan_options, template.configuration["scanners"])
    config = {
        **({"scan_options": scan_options} if scan_options else {}),
        **({"project_runners": True} if data.get("project_runners") else {}),
        "application": app,
        "allowed_modes": modes,
        "ci_enabled": data.get("ci_enabled", False),
        "ci_mode": data.get("ci_mode", "baseline"),
        "ci_scanners": data.get(
            "ci_scanners",
            ["zap"]
            if "zap" in template.configuration["scanners"]
            else [next(iter(template.configuration["scanners"]))],
        ),
        "deployment": data.get("deployment", {}),
    }
    if (
        type(config["ci_enabled"]) is not bool
        or not isinstance(config["ci_mode"], str)
        or config["ci_mode"] not in MODES
        or not isinstance(config["ci_scanners"], list)
        or not config["ci_scanners"]
        or any(not isinstance(s, str) for s in config["ci_scanners"])
        or not set(config["ci_scanners"]) <= set(template.configuration["scanners"])
    ):
        raise serializers.ValidationError("Invalid CI scan profile")
    dep = config["deployment"]
    source_application = "source_snapshot_id" in app
    if dep and (template.mode == "existing" or source_application):
        raise serializers.ValidationError(
            "Deployment metadata is observed from the trusted remote probe or source build, not entered manually"
        )
    if config["ci_enabled"] and config["ci_mode"] not in modes:
        raise serializers.ValidationError("CI mode must be approved for this environment")
    if (
        config["ci_enabled"]
        and template.mode == "existing"
        and (u.scheme != "https" or not template.configuration.get("deployment_probe"))
    ):
        raise serializers.ValidationError(
            "External CI requires an HTTPS environment and administrator-approved deployment probe"
        )
    if config["ci_enabled"] and source_application:
        snapshot = SourceSnapshot.objects.filter(project=p, pk=app["source_snapshot_id"]).first()
        if (
            not snapshot
            or snapshot.origin.get("kind") != "gitlab"
            or not snapshot.origin.get("commit_sha")
            or not snapshot.origin.get("web_url")
        ):
            raise serializers.ValidationError(
                "Source-build CI requires an imported GitLab snapshot with exact repository and commit"
            )
    if dep:
        if (
            not isinstance(dep, dict)
            or set(dep) != {"repository", "commit_sha", "image_id"}
            or not all(isinstance(v, str) for v in dep.values())
            or not re.fullmatch(r"[a-f0-9]{40}", dep["commit_sha"])
            or not re.fullmatch(r"sha256:[a-f0-9]{64}", dep["image_id"])
        ):
            raise serializers.ValidationError("Invalid deployment provenance")
        repo = RepositoryConnection.objects.filter(project=p, web_url=dep["repository"]).first()
        if (
            not repo
            or not SourceSnapshot.objects.filter(
                project=p,
                origin__kind="gitlab",
                origin__remote_project_id=repo.remote_project_id,
                origin__commit_sha=dep["commit_sha"],
            ).exists()
        ):
            raise serializers.ValidationError(
                "Import the exact GitLab commit before binding a deployment"
            )
    if (
        config["ci_enabled"]
        and template.mode == "local_docker"
        and not source_application
        and not dep
    ):
        raise serializers.ValidationError(
            "CI requires a local deployed image mapped to an imported commit and an allowed profile"
        )
    mock = DastTarget(project=p, name=name.strip(), origin=origin, auth_ref=auth, openapi=spec)
    profile = auth_source(template).get(auth, {})
    if profile.get("type") in {"form", "oidc"} and u.scheme != "https":
        raise serializers.ValidationError("Form and OIDC authentication require HTTPS")
    dast.auth_workflow_profile(mock, {"auth": auth_source(template)})
    return (
        {"name": name.strip(), "origin": origin, "auth_ref": auth, "max_rps": rps, "openapi": spec},
        template,
        runner,
        config,
    )


class Environments(APIView):
    def get(self, request, id):
        p = authorize(request.user, id)
        expire(p)
        return Response(
            {
                "results": [
                    environment_data(e)
                    for e in Environment.objects.filter(target__project=p)
                    .select_related(
                        "target__project",
                        "target__created_by",
                        "target__approved_by",
                        "runner__created_by",
                        "runner__project",
                        "template",
                    )
                    .order_by("-target__created_at")
                ]
            }
        )

    def post(self, request, id):
        p = authorize(request.user, id, "target:edit")
        fields, template, runner, cfg = parse_environment(p, request.data)
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(pk=p.id)
            authorize(request.user, id, "target:edit")
            target = DastTarget.objects.create(project=p, created_by=request.user, **fields)
            target.network_ref = "environment-" + target.id.hex
            target.save(update_fields=["network_ref"])
            env = Environment.objects.create(
                target=target, template=template, runner=runner, pool_id=request.data.get("pool_id") or None, configuration=cfg
            )
            if template.mode == "existing":
                record_review(env, request.user, "requested")
            audit(p, request.user, "environment.created", target.id)
        return Response(environment_data(env), status=201)


class Detail(APIView):
    def get(self, request, id, target_id):
        env = get_env(request.user, id, target_id)
        expire(env.target.project)
        return Response(environment_data(env))

    def put(self, request, id, target_id):
        with transaction.atomic():
            env = get_env(request.user, id, target_id, "target:edit", lock=True)
            if (
                not isinstance(request.data, dict)
                or request.data.get("revision") != env.target.revision
                or type(request.data.get("revision")) is not int
            ):
                raise Conflict("Environment changed; reload its current revision")
            why = reason(request.data)
            expire(env.target.project)
            if (
                env.operations.filter(status__in=ACTIVE).exists()
                or DastRun.objects.filter(target=env.target, status__in=ACTIVE).exists()
            ):
                raise Conflict("Wait for or cancel active operations and scans")
            fields, template, runner, cfg = parse_environment(env.target.project, request.data, env)
            t = env.target
            for key, value in fields.items():
                setattr(t, key, value)
            t.revision += 1
            t.last_modified_by = request.user
            t.approved_by = None
            t.approved_at = None
            t.approval_reason = ""
            t.workflow_history.append(
                {
                    "revision": t.revision,
                    "actor": request.user.username,
                    "reason": why,
                    "at": timezone.now().isoformat(),
                }
            )
            t.save()
            env.template = template
            env.runner = runner
            env.pool_id = request.data.get("pool_id", env.pool_id) or None
            env.configuration = cfg
            env.runtime_binding = {}
            env.build_evidence = {}
            env.state = "draft"
            env.verified_revision = None
            env.verified_at = None
            env.verified_configuration_sha256 = ""
            env.checks = []
            env.save()
            if template.mode == "existing":
                record_review(env, request.user, "requested", why)
            audit(t.project, request.user, "environment.updated", t.id)
        return Response(environment_data(env))


class Operations(APIView):
    def post(self, request, id, target_id):
        with transaction.atomic():
            env = get_env(request.user, id, target_id, "target:edit", lock=True)
            authorize(request.user, id, "scan:run:dast")
            if env.state == "rejected":
                raise serializers.ValidationError("Edit the rejected environment before retrying")
            if env.template.mode == "existing" and not scope_approved(env):
                raise PermissionDenied(
                    "Approve the destination and scope before any connection check"
                )
            if dast.uses_auth(env.target):
                authorize(request.user, id, "authprofile:use")
            if (
                not isinstance(request.data, dict)
                or set(request.data) != {"kind"}
                or not isinstance(request.data["kind"], str)
                or request.data["kind"] not in {"provision", "check"}
            ):
                raise serializers.ValidationError("Choose provision or check")
            expire(env.target.project)
            if (
                env.operations.filter(status__in=ACTIVE).exists()
                or DastRun.objects.filter(target=env.target, status__in=ACTIVE).exists()
            ):
                raise Conflict("An operation or scan is already active")
            if not env.pool_id and not env.configuration.get("project_runners") and not usable(env.runner):
                raise serializers.ValidationError("Selected runner is not available")
            from .deployment_attestations import revoke

            revoke(env)
            env.state = "draft"
            env.verified_revision = None
            env.verified_at = None
            env.verified_configuration_sha256 = ""
            env.checks = []
            env.save()
            if env.template.mode != "existing":
                env.target.approved_by = None
                env.target.approved_at = None
                env.target.approval_reason = ""
                env.target.save(update_fields=["approved_by", "approved_at", "approval_reason"])
            op = EnvironmentOperation.objects.create(
                environment=env,
                target_revision=env.target.revision,
                runner=env.runner,
                kind=request.data["kind"],
                created_by=request.user,
            )
            if env.template.mode == "existing" and not review_requested(env):
                record_review(env, request.user, "requested")
            audit(env.target.project, request.user, "environment.operation_queued", op.id)
        return Response(operation_data(op), status=201)


class Cancel(APIView):
    def post(self, request, id, target_id, operation_id):
        with transaction.atomic():
            env = get_env(request.user, id, target_id, "target:edit", lock=True)
            op = env.operations.filter(pk=operation_id).first()
            if op is None:
                raise Http404
            if op.status in ACTIVE:
                op.status = "cancelled"
                op.finished_at = timezone.now()
                op.save(update_fields=["status", "finished_at"])
                audit(env.target.project, request.user, "environment.operation_cancelled", op.id)
        return Response(operation_data(op))


class Submit(APIView):
    def post(self, request, id, target_id):
        with transaction.atomic():
            env = get_env(request.user, id, target_id, "target:edit", lock=True)
            if (
                not isinstance(request.data, dict)
                or request.data.get("revision") != env.target.revision
                or type(request.data.get("revision")) is not int
            ):
                raise Conflict("Environment revision changed")
            if env.state == "rejected":
                raise serializers.ValidationError(
                    "Edit the rejected environment before resubmitting"
                )
            if not verified(env):
                raise serializers.ValidationError(
                    "Run a successful connection check before submitting"
                )
            if not review_requested(env):
                record_review(env, request.user, "requested")
            env.state = "pending"
            env.save(update_fields=["state"])
            audit(env.target.project, request.user, "environment.submitted", env.target_id)
        return Response(environment_data(env))


def approve_environment(user, env, data, *, administrative=False):
    t = env.target
    why = reason(data)
    if data.get("revision") != t.revision or type(data.get("revision")) is not int:
        raise Conflict("Environment revision changed")
    if administrative and not is_system_admin(user):
        raise PermissionDenied("ASOC Administrator required")
    simplified = (
        env.template.mode == "local_docker" and settings_value(t.project) and admin(user, t.project)
    )
    if not has_permission(user, t.project, "target:approve") and not simplified:
        raise PermissionDenied("Security Approver required")
    if (
        user.id in {t.created_by_id, t.last_modified_by_id}
        and not simplified
        and not administrative
    ):
        raise PermissionDenied("Independent approval required")
    if (
        env.template.mode != "existing"
        and effective_state(env) != "pending"
        and not (effective_state(env) == "verified" and review_requested(env))
    ):
        raise serializers.ValidationError("Submit the verified current revision for approval first")
    if env.state == "rejected":
        raise serializers.ValidationError("Revise the rejected environment first")
    t.approved_by = user
    t.approved_at = timezone.now()
    t.approval_reason = why
    t.save(update_fields=["approved_by", "approved_at", "approval_reason"])
    env.state = "ready" if verified(env) else "draft"
    env.administrative_approval_revision = t.revision if administrative else None
    env.save(update_fields=["state", "administrative_approval_revision"])
    record_review(env, user, "admin_approved" if administrative else "approved", why)
    if administrative:
        from .system_admin import audit as system_audit

        system_audit(
            user,
            "environment.administrative_approval",
            t.id,
            why,
            {"project_id": str(t.project_id), "revision": t.revision, "origin": t.origin},
        )
    audit(
        t.project,
        user,
        "environment.administrative_approval"
        if administrative
        else "environment.local_self_approved"
        if simplified and user.id in {t.created_by_id, t.last_modified_by_id}
        else "environment.approved",
        t.id,
    )


class Approve(APIView):
    def post(self, request, id, target_id):
        with transaction.atomic():
            env = get_env(request.user, id, target_id, lock=True)
            approve_environment(request.user, env, request.data)
        return Response(environment_data(env))


class AdministrativeApprove(APIView):
    def post(self, request, id, target_id):
        from .system_admin import require_admin

        with transaction.atomic():
            require_admin(request.user)
            env = get_env(request.user, id, target_id, lock=True)
            approve_environment(request.user, env, request.data, administrative=True)
        return Response(environment_data(env))


class Reject(APIView):
    def post(self, request, id, target_id):
        with transaction.atomic():
            env = get_env(request.user, id, target_id, "target:approve", lock=True)
            t = env.target
            why = reason(request.data)
            if (
                type(request.data.get("revision")) is not int
                or request.data["revision"] != t.revision
            ):
                raise Conflict("Environment revision changed")
            if request.user.id in {t.created_by_id, t.last_modified_by_id}:
                raise PermissionDenied("Independent approval required")
            if not review_requested(env) and env.state != "pending":
                raise Conflict("No pending environment review")
            if env.operations.filter(status__in=ACTIVE).exists():
                raise Conflict("Wait for or cancel the active connection check")
            record_review(env, request.user, "rejected", why)
            t.approved_by = None
            t.approved_at = None
            t.approval_reason = ""
            t.save(update_fields=["approved_by", "approved_at", "approval_reason"])
            env.state = "rejected"
            env.verified_revision = None
            env.verified_at = None
            env.verified_configuration_sha256 = ""
            env.save()
            audit(t.project, request.user, "environment.rejected", t.id)
        return Response(environment_data(env))


def valid_routing(env, b):
    expected = names(env)
    if (
        not isinstance(b, dict)
        or set(b) - {"network", "target_container", "connection", "gateway_egress_network"}
        or any(b.get(k) != expected[k] for k in ["network", "target_container"])
    ):
        return False
    connection = b.get("connection", {})
    if env.template.mode == "local_docker":
        return connection == {"mode": "local_docker"} and "gateway_egress_network" not in b
    return b.get("gateway_egress_network") == expected["gateway_egress_network"] and connection == {
        "mode": "existing",
        "gateway_host": "appsec-target",
        "gateway_port": 8080,
        "allowed_cidrs": env.template.configuration["allowed_cidrs"],
    }


class Internal(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def dispatch(self, *args, **kwargs):
        with transaction.atomic():
            return super().dispatch(*args, **kwargs)

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        token = request.headers.get("Authorization", "").removeprefix("Bearer ")
        if "operation_id" not in kwargs:
            self.runner = authenticate(token, lock=True)
            return
        try:
            claims = signing.loads(token, salt="environment-operation", max_age=1860)
            op = EnvironmentOperation.objects.select_related(
                "environment__target__project",
                "environment__runner__created_by",
                "environment__runner__project",
                "environment__template",
                "runner__created_by",
                "runner__project",
                "created_by",
            ).get(pk=kwargs["operation_id"])
            Project.objects.select_for_update(no_key=True).get(pk=op.environment.target.project_id)
            # A cancellation, revision update or runner rotation may have committed while
            # acquiring the project lock. Never authorize from the pre-lock snapshot.
            op = (
                EnvironmentOperation.objects.select_for_update(of=("self",))
                .select_related(
                    "environment__target__project",
                    "environment__runner__created_by",
                    "environment__runner__project",
                    "environment__template",
                    "runner__created_by",
                    "runner__project",
                    "created_by",
                )
                .get(pk=op.id)
            )
            env = op.environment
            if (
                claims
                != {
                    "operation": str(op.id),
                    "runner": str(op.runner_id),
                    "runner_revision": op.runner_revision,
                    "target_revision": op.target_revision,
                }
                or not usable(op.runner)
                or op.runner.revision != op.runner_revision
                or not runner_pools.environment_worker(env, op.runner)
                or env.target.revision != op.target_revision
                or op.deadline is None
                or op.deadline <= timezone.now()
                or op.configuration_sha256 != configuration_digest(env)
                or (op.status != "running" and not isinstance(self, Complete))
                or (env.template.mode == "existing" and not scope_approved(env))
                or not has_permission(op.created_by, env.target.project, "target:edit")
                or (
                    dast.uses_auth(env.target)
                    and (
                        not has_permission(op.created_by, env.target.project, "authprofile:use")
                        or not has_permission(
                            op.runner.created_by, env.target.project, "authprofile:use"
                        )
                    )
                )
            ):
                raise ValueError()
            self.operation = op
        except (ValueError, TypeError, signing.BadSignature, EnvironmentOperation.DoesNotExist):
            raise AuthenticationFailed(
                "Environment operation capability revoked or expired"
            ) from None


class Lease(Internal):
    def post(self, request):
        if (
            not isinstance(request.data, dict)
            or set(request.data) != {"capabilities"}
            or not isinstance(request.data["capabilities"], list)
            or "env_onboarding_v1" not in request.data["capabilities"]
            or any(
                not isinstance(c, str)
                or c
                not in {
                    "env_onboarding_v1",
                    "environment_gateway_v1",
                    "source_build_v1",
                    "external_deployment_attestation_v1",
                }
                for c in request.data["capabilities"]
            )
        ):
            raise serializers.ValidationError("Environment onboarding capability required")
        runner_pools.touch(self.runner)
        if not runner_pools.available(self.runner):
            return Response(status=204)
        EnvironmentOperation.objects.filter(environment__target__project_id__in=runner_pools.worker_projects(self.runner), status="running", deadline__lt=timezone.now()).update(status="timed_out", finished_at=timezone.now())
        from django.db.models import Q
        assignment = Q(runner=self.runner, environment__pool__isnull=True) | Q(runner__isnull=True, environment__configuration__project_runners=True)
        if self.runner.pool_id:
            assignment |= Q(environment__pool_id=self.runner.pool_id, runner__isnull=True)
        rows = EnvironmentOperation.objects.select_for_update(skip_locked=True, of=("self",)).filter(
            assignment, environment__target__project_id__in=runner_pools.worker_projects(self.runner), status="queued"
        ).select_related(
            "environment__target__project",
            "environment__runner__created_by",
            "environment__runner__project",
            "environment__template",
            "created_by",
        )
        if self.runner.pool_id:
            eligible = [t.id for t in self.runner.pool.templates.all() if set(t.configuration["scanners"]) <= set(self.runner.scanners)]
            rows = rows.filter(environment__template_id__in=eligible)
        supported_templates = [t.id for t in EnvironmentTemplate.objects.filter(project_id=self.runner.project_id) if set(t.configuration["scanners"]) <= set(self.runner.scanners)]
        rows = rows.filter(environment__template_id__in=supported_templates)
        if "environment_gateway_v1" not in request.data["capabilities"]:
            rows = rows.exclude(environment__template__mode="existing")
        if "source_build_v1" not in request.data["capabilities"]:
            rows = rows.exclude(
                environment__configuration__application__has_key="source_snapshot_id"
            )
        if "external_deployment_attestation_v1" not in request.data["capabilities"]:
            rows = rows.exclude(kind="attest_deployment")
        op = next((row for row in rows.order_by("created_at")
                   if runner_pools.environment_worker(row.environment, self.runner)
                   and (not dast.uses_auth(row.environment.target)
                        or has_permission(self.runner.created_by, row.environment.target.project,
                                          "authprofile:use"))), None)
        if op is None:
            return Response(status=204)
        env = op.environment
        scope_changed = env.target.revision != op.target_revision or (
            env.template.mode == "existing" and not scope_approved(env)
        )
        authorization_changed = not has_permission(op.created_by, env.target.project, "target:edit") or (
            dast.uses_auth(env.target) and (
                not has_permission(op.created_by, env.target.project, "authprofile:use")
                or not has_permission(self.runner.created_by, env.target.project, "authprofile:use")
            )
        )
        if scope_changed or authorization_changed:
            failed_kind = "network" if scope_changed else "auth"
            op.status = "failed"
            op.finished_at = timezone.now()
            op.checks = [
                {"kind": kind, "status": "failed" if kind == failed_kind else "skipped",
                 "code": ("scope_approval_changed" if scope_changed else "authorization_changed")
                 if kind == failed_kind else "not_run"}
                for kind in sorted(CHECK_KINDS)
            ]
            op.save(update_fields=["status", "finished_at", "checks"])
            env.checks = op.checks
            env.save(update_fields=["checks"])
            audit(env.target.project, op.created_by, "environment.operation_failed", op.id)
            return Response(status=204)
        try:
            b = runtime_binding(env, require_verified=False)
            auth = dast.runner_auth(env.target, b)
            configuration_sha = configuration_digest(env)
        except serializers.ValidationError:
            op.status = "failed"
            op.finished_at = timezone.now()
            op.checks = [
                {
                    "kind": kind,
                    "status": "failed" if kind == "auth" else "skipped",
                    "code": "auth_failed" if kind == "auth" else "not_run",
                }
                for kind in sorted(CHECK_KINDS)
            ]
            op.save(update_fields=["status", "finished_at", "checks"])
            env.checks = op.checks
            env.save(update_fields=["checks"])
            audit(env.target.project, op.created_by, "environment.operation_failed", op.id)
            return Response(status=204)
        op.status = "running"
        op.runner = self.runner
        op.runner_revision = self.runner.revision
        op.deadline = timezone.now() + timedelta(
            seconds=300 if op.kind == "attest_deployment" else 1800
        )
        op.configuration_sha256 = configuration_sha
        op.save()
        token = signing.dumps(
            {
                "operation": str(op.id),
                "runner": str(op.runner_id),
                "runner_revision": op.runner_revision,
                "target_revision": op.target_revision,
            },
            salt="environment-operation",
        )
        return Response(
            {
                "operation_id": str(op.id),
                "capability": token,
                "deadline": op.deadline,
                "kind": op.kind,
                "revision": op.target_revision,
                "target_id": str(env.target_id),
                "origin": env.target.origin,
                "max_rps": env.target.max_rps,
                "openapi": env.target.openapi,
                "auth": auth,
                "configuration": env.configuration,
                "template": {k: v for k, v in resolved_template(env).items() if k != "auth"},
                "mode": env.template.mode,
                "binding": env.runtime_binding or None,
                "build_evidence": env.build_evidence,
                **(
                    {"attestation_challenge": op.attestation_challenge}
                    if op.kind == "attest_deployment"
                    else {}
                ),
                **(
                    __import__("core.environment_builds", fromlist=["lease_source"]).lease_source(
                        env, op
                    )
                    if "source_snapshot_id" in env.configuration.get("application", {})
                    else {}
                ),
            }
        )


class State(Internal):
    def get(self, request, operation_id):
        return Response(
            {"status": self.operation.status, "revision": self.operation.target_revision}
        )

    post = get


class Complete(Internal):
    def post(self, request, operation_id):
        op = self.operation
        env = op.environment
        data = request.data
        if (
            not isinstance(data, dict)
            or set(data) - {"status", "checks", "binding", "deployment", "build_evidence"}
            or not isinstance(data.get("status"), str)
            or data.get("status") not in {"completed", "failed"}
            or not isinstance(data.get("checks"), list)
            or len(data["checks"]) != 6
        ):
            raise serializers.ValidationError("Six real onboarding check results are required")
        checks = data["checks"]
        if (
            any(
                not isinstance(c, dict)
                or set(c) != {"kind", "status", "code"}
                or any(not isinstance(c[key], str) for key in ["kind", "status", "code"])
                or c["kind"] not in CHECK_KINDS
                or c["status"] not in {"passed", "failed", "skipped"}
                or c["code"] not in CHECK_CODES
                for c in checks
            )
            or {c["kind"] for c in checks} != CHECK_KINDS
        ):
            raise serializers.ValidationError("Invalid sanitized check evidence")
        successful_codes = {
            "network": "network_ready",
            "dns": "dns_ready",
            "application": "application_ready",
            "tls": "tls_verified",
            "auth": "auth_verified",
            "scanners": "scanners_ready",
        }
        skipped_codes = {"tls": "tls_not_applicable", "auth": "auth_not_required"}
        if any(
            (c["status"] == "passed" and c["code"] != successful_codes[c["kind"]])
            or (
                c["status"] == "skipped"
                and c["code"] != skipped_codes.get(c["kind"])
                and not (data["status"] == "failed" and c["code"] == "not_run")
            )
            for c in checks
        ):
            raise serializers.ValidationError("Check outcomes must match their diagnostic codes")
        states = {c["kind"]: c["status"] for c in checks}
        if data["status"] == "completed" and (
            any(states[k] != "passed" for k in ["network", "dns", "application", "scanners"])
            or states["tls"]
            != ("passed" if env.target.origin.startswith("https://") else "skipped")
            or states["auth"] != ("passed" if dast.uses_auth(env.target) else "skipped")
            or not valid_routing(env, data.get("binding"))
        ):
            raise serializers.ValidationError(
                "Successful checks and the approved runtime binding are required"
            )
        if (
            "binding" in data
            and data["binding"] is not None
            and not valid_routing(env, data["binding"])
        ):
            raise serializers.ValidationError("Unexpected runtime network binding")
        body_digest = digest(data)
        if op.status != "running":
            if op.completion_sha256 == body_digest:
                return Response(operation_data(op))
            raise Conflict("Operation already finalized")
        if op.kind == "attest_deployment":
            from .deployment_attestations import record

            if data["status"] == "completed":
                record(env, op, data.get("deployment"))
            elif data.get("deployment") is not None:
                raise serializers.ValidationError(
                    "Failed deployment checks cannot create attestations"
                )
            op.status = data["status"]
            op.checks = checks
            op.finished_at = timezone.now()
            op.completion_sha256 = body_digest
            op.save()
            audit(env.target.project, op.created_by, "environment.operation_" + op.status, op.id)
            return Response(operation_data(op))
        if data.get("deployment") is not None:
            raise serializers.ValidationError("Deployment claims require an attestation operation")
        source_application = "source_snapshot_id" in env.configuration.get("application", {})
        if source_application and (data.get("build_evidence") or data["status"] == "completed"):
            from .environment_builds import complete_build

            env.build_evidence = complete_build(
                env, data.get("binding"), data.get("build_evidence")
            )
            op.build_evidence = env.build_evidence
        elif data.get("build_evidence"):
            raise serializers.ValidationError("Unexpected source build evidence")
        op.status = data["status"]
        op.checks = checks
        op.finished_at = timezone.now()
        op.completion_sha256 = body_digest
        op.save()
        env.checks = checks
        if data.get("binding"):
            env.runtime_binding = data["binding"]
        if op.status == "completed":
            env.state = (
                "ready" if env.template.mode == "existing" and scope_approved(env) else "verified"
            )
            env.verified_revision = env.target.revision
            env.verified_at = timezone.now()
            env.verified_configuration_sha256 = op.configuration_sha256
        else:
            env.state = "draft"
            env.verified_revision = None
            env.verified_at = None
            env.verified_configuration_sha256 = ""
        env.save()
        audit(env.target.project, op.created_by, "environment.operation_" + op.status, op.id)
        return Response(operation_data(op))
