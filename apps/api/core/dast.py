"""Approved isolated-network DAST. No arbitrary URL probing from the web process."""

import json
import os
import re
import ssl
import stat
from datetime import timedelta
from urllib.parse import urlsplit

from django.conf import settings
from django.core import signing
from django.db import transaction
from django.http import Http404
from django.utils import timezone
from rest_framework import serializers
from rest_framework.exceptions import AuthenticationFailed, PermissionDenied
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from services.dast.openapi_scope import METHODS, classify, scenario_paths

from .authorization import authorize, has_permission
from .dast_models import DastOccurrence, DastRun, DastTarget
from .gates import digest
from .models import AuditEvent, Finding, Project, RepositoryConnection, SourceSnapshot
from .openapi_yaml import parse_openapi_yaml
from .postman import convert as convert_postman
from .project_views import StrictInput
from .runner_identities import authenticate, usable
from .runner_models import RunnerIdentity
from .services import Conflict

SCANNERS = {"nuclei", "zap"}


def config():
    path = settings.DAST_CONFIG_PATH
    if not path.exists():
        return {"networks": {}}
    try:
        info = path.stat()
        if (
            info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) & 0o077
            or info.st_size > 1024 * 1024
        ):
            raise ValueError()
        data = json.loads(path.read_text())
        if not isinstance(data.get("networks"), dict):
            raise ValueError()
        return data
    except (OSError, ValueError, TypeError):
        raise serializers.ValidationError("DAST operator configuration unavailable") from None


def binding(target):
    try:
        value = config()["networks"][target.network_ref]
        parsed = urlsplit(target.origin)
        if (
            str(value["project_id"]) != str(target.project_id)
            or value["origin"] != target.origin
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or parsed.path not in {"", "/"}
            or parsed.scheme not in {"http", "https"}
            or not value["network"].startswith("appsec-dast-")
            or value.get("isolation") != "internal-single-target"
            or not value.get("target_container")
        ):
            raise ValueError()
        if parsed.scheme == "https":
            ca = value.get("tls_ca_pem")
            if (
                target.origin != "https://appsec-target:8443"
                or not isinstance(ca, str)
                or not 1 <= len(ca) <= 16384
                or "PRIVATE KEY" in ca
            ):
                raise ValueError()
            try:
                ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=ca)
            except (ValueError, ssl.SSLError):
                raise ValueError() from None
        if target.auth_ref and target.auth_ref not in value.get("auth", {}):
            raise ValueError()
        auth = value.get("auth", {}).get(target.auth_ref, {})
        if auth.get("type") in {"form", "oidc"} and parsed.scheme != "https":
            raise ValueError()
        if "deployment" in value:
            dep = value["deployment"]
            if (
                not isinstance(dep, dict)
                or set(dep) != {"repository", "commit_sha", "image_id"}
                or not isinstance(dep["repository"], str)
                or not re.fullmatch(r"[a-f0-9]{40}", dep["commit_sha"])
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", dep["image_id"])
            ):
                raise ValueError()
            repo = RepositoryConnection.objects.filter(
                project_id=target.project_id, web_url=dep["repository"]
            ).first()
            if (
                not repo
                or not SourceSnapshot.objects.filter(
                    project_id=target.project_id,
                    origin__kind="gitlab",
                    origin__remote_project_id=repo.remote_project_id,
                    origin__web_url=repo.web_url,
                    origin__commit_sha=dep["commit_sha"],
                ).exists()
            ):
                raise ValueError()
        return value
    except (ValueError, KeyError, TypeError):
        raise serializers.ValidationError(
            "Target has no approved isolated network binding"
        ) from None


def runner_auth(target, b):
    profile = b.get("auth", {}).get(target.auth_ref)
    if not profile or profile.get("type") != "oidc":
        return profile
    from services.dast.oidc_session import profile_id, session_path

    path = session_path(settings.DAST_CONFIG_PATH, target.network_ref, target.auth_ref)
    try:
        info = path.stat()
        if info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > 8192:
            raise ValueError()
        session = json.loads(path.read_text())
        if (
            session["binding"] != profile_id(b, profile)
            or session["expires_at"] <= timezone.now().timestamp()
            or not isinstance(session["value"], str)
            or not 1 <= len(session["value"]) <= 4096
        ):
            raise ValueError()
        return {
            **profile,
            "type": "bearer",
            "value": session["value"],
            "expires_at": session["expires_at"],
        }
    except (OSError, TypeError, ValueError, KeyError):
        raise serializers.ValidationError("Renew the target OIDC session") from None


def ready(target):
    return (
        target.enabled
        and target.approved_by_id is not None
        and has_permission(target.approved_by, target.project, "target:approve")
    )


def target_data(t):
    scope = classify(t.openapi)
    return {
        "id": t.id,
        "name": t.name,
        "origin": t.origin,
        "network_ref": t.network_ref,
        "auth_ref": t.auth_ref,
        "max_rps": t.max_rps,
        "revision": t.revision,
        "approved": ready(t),
        "approved_by": t.approved_by.username if t.approved_by_id else None,
        "openapi_paths": len(t.openapi.get("paths", {})),
        "eligible_gets": scope.eligible_gets,
        "scenario_steps": len(scenario_paths(t.openapi)),
        "skipped_operations": scope.skipped,
        "deployment_provenance": "unknown",
    }


def run_data(r):
    return {
        "id": r.id,
        "target_id": r.target_id,
        "target_revision": r.target_revision,
        "scanner": r.scanner,
        "mode": r.profile.get("mode", "baseline"),
        "status": r.status,
        "coverage": r.coverage,
        "diagnostic_code": r.diagnostic_code,
        "created_at": r.created_at,
        "finished_at": r.finished_at,
        "findings": r.dastoccurrence_set.count(),
        "report_sha256": r.report_sha256 or None,
        "deployment_provenance": "image_revision_observed"
        if r.health.get("deployment")
        else "unknown",
        "health": r.health,
    }


def validate_openapi(spec, origin):
    if spec == {}:
        return {}
    if (
        not isinstance(spec, dict)
        or len(json.dumps(spec)) > 1024 * 1024
        or not re.fullmatch(r"3\.\d+\.\d+", str(spec.get("openapi", "")))
        or not isinstance(spec.get("paths"), dict)
        or len(spec["paths"]) > 500
    ):
        raise serializers.ValidationError("Only bounded OpenAPI 3 JSON is supported")

    def walk(v, depth=0):
        if depth > 30:
            raise serializers.ValidationError("OpenAPI nesting limit")
        if isinstance(v, dict):
            if "$ref" in v and (not isinstance(v["$ref"], str) or not v["$ref"].startswith("#/")):
                raise serializers.ValidationError("External OpenAPI references are forbidden")
            for k, item in v.items():
                if k in {"callbacks", "webhooks", "links"} and item:
                    raise serializers.ValidationError(
                        "Callbacks, links and webhooks are outside this profile"
                    )
                walk(item, depth + 1)
        elif isinstance(v, list):
            for item in v:
                walk(item, depth + 1)

    walk(spec)

    def validate_servers(obj):
        if not isinstance(obj, dict):
            raise serializers.ValidationError("Invalid OpenAPI path or operation")
        servers = obj.get("servers", [])
        if not isinstance(servers, list) or any(
            not isinstance(server, dict)
            or not isinstance(server.get("url"), str)
            or server["url"].rstrip("/") != origin.rstrip("/")
            for server in servers
        ):
            raise serializers.ValidationError("OpenAPI server must match approved target origin")

    validate_servers(spec)
    for item in spec["paths"].values():
        validate_servers(item)
        for method in METHODS.intersection(item):
            validate_servers(item[method])
    for path in spec["paths"]:
        if (
            not isinstance(path, str)
            or not path.startswith("/")
            or any(c in path for c in ["..", "\\", "?", "#", "\x00"])
        ):
            raise serializers.ValidationError("Invalid API path")
    sequence = spec.get("x-asoc-get-sequence")
    if "x-asoc-get-sequence" in spec and (
        not isinstance(sequence, list)
        or len(sequence) > 100
        or any(not isinstance(path, str) or path not in spec["paths"] for path in sequence)
    ):
        raise serializers.ValidationError("Invalid ordered GET sequence")
    if "path_limit" in classify(spec).skipped:
        raise serializers.ValidationError("Baseline supports at most 100 distinct paths")
    return spec


class TargetInput(StrictInput):
    name = serializers.CharField(max_length=200)
    network_ref = serializers.CharField(max_length=100)
    auth_ref = serializers.CharField(max_length=100, required=False, default="", allow_blank=True)
    max_rps = serializers.IntegerField(min_value=1, max_value=25, default=5)
    postman = serializers.JSONField(required=False)
    environment = serializers.JSONField(required=False)
    openapi = serializers.JSONField(required=False)
    openapi_yaml = serializers.CharField(
        required=False, trim_whitespace=False, max_length=512 * 1024
    )

    def validate(self, data):
        if "postman" in data and ("openapi" in data or "openapi_yaml" in data):
            raise serializers.ValidationError("Supply one API specification")
        if "environment" in data and "postman" not in data:
            raise serializers.ValidationError("Environment requires a Postman collection")
        if "openapi_yaml" in data:
            if "openapi" in data:
                raise serializers.ValidationError("Supply one OpenAPI document")
            data["openapi"] = parse_openapi_yaml(data.pop("openapi_yaml"))
        return data


class Targets(APIView):
    def get(self, request, id):
        p = authorize(request.user, id)
        manage = has_permission(request.user, p, "target:edit")
        choices = (
            [
                {
                    "network_ref": key,
                    "origin": v["origin"],
                    "auth_refs": list(v.get("auth", {})),
                    "auth_methods": {
                        ref: auth.get("type", "") for ref, auth in v.get("auth", {}).items()
                    },
                    "scanners": list(v.get("scanners", {})),
                }
                for key, v in config()["networks"].items()
                if str(v.get("project_id")) == str(id)
            ]
            if manage
            else []
        )
        return Response(
            {
                "results": [
                    target_data(t)
                    for t in DastTarget.objects.filter(project=p).select_related(
                        "approved_by", "project"
                    )
                ],
                "bindings": choices,
                "can_manage": manage,
                "can_approve": has_permission(request.user, p, "target:approve"),
                "can_run": has_permission(request.user, p, "scan:run:dast"),
                "can_use_auth": has_permission(request.user, p, "authprofile:use"),
            }
        )

    def post(self, request, id):
        authorize(request.user, id, "target:edit")
        data = TargetInput(data=request.data)
        data.is_valid(raise_exception=True)
        with transaction.atomic():
            p = Project.objects.select_for_update(no_key=True).get(id=id)
            authorize(request.user, id, "target:edit")
            values = data.validated_data
            value = config()["networks"].get(values["network_ref"], {})
            if str(value.get("project_id")) != str(id):
                raise serializers.ValidationError("Unknown project network binding")
            if "postman" in values:
                values["openapi"] = convert_postman(
                    values.pop("postman"), values.pop("environment", {}), value["origin"]
                )
            target = DastTarget(
                project=p, origin=value["origin"], created_by=request.user, **values
            )
            binding(target)
            target.openapi = validate_openapi(target.openapi, target.origin)
            target.save()
            AuditEvent.objects.create(
                project=p, actor=request.user, action="dast.target_created", resource_id=target.id
            )
        return Response(target_data(target), status=201)


class Approve(APIView):
    def post(self, request, id, target_id):
        authorize(request.user, id, "target:approve")
        with transaction.atomic():
            p = Project.objects.select_for_update(no_key=True).get(id=id)
            authorize(request.user, id, "target:approve")
            t = DastTarget.objects.filter(id=target_id, project=p).first()
            if t is None:
                raise Http404
            if t.created_by_id == request.user.id:
                raise PermissionDenied("Target creator cannot approve their own target")
            if (
                set(request.data) != {"reason"}
                or not isinstance(request.data["reason"], str)
                or not 3 <= len(request.data["reason"]) <= 2000
            ):
                raise serializers.ValidationError("Approval reason required")
            validate_openapi(t.openapi, t.origin)
            binding(t)
            t.approved_by = request.user
            t.approved_at = timezone.now()
            t.approval_reason = request.data["reason"]
            t.save(update_fields=["approved_by", "approved_at", "approval_reason"])
            AuditEvent.objects.create(
                project=p,
                actor=request.user,
                action="dast.target_approved",
                resource_id=t.id,
            )
        return Response(target_data(t))


class RunInput(StrictInput):
    target_id = serializers.UUIDField()
    scanner = serializers.ChoiceField(choices=sorted(SCANNERS))
    mode = serializers.ChoiceField(
        choices=["baseline", "healthcheck", "scenario"], default="baseline"
    )


class Runs(APIView):
    def get(self, request, id):
        authorize(request.user, id, "run:read")
        return Response(
            {
                "results": [
                    run_data(r)
                    for r in DastRun.objects.filter(target__project_id=id).order_by("-created_at")[
                        :100
                    ]
                ]
            }
        )

    def post(self, request, id):
        authorize(request.user, id, "scan:run:dast")
        data = RunInput(data=request.data)
        data.is_valid(raise_exception=True)
        key = request.headers.get("Idempotency-Key", "")
        if not 1 <= len(key) <= 128:
            raise serializers.ValidationError("Idempotency-Key required")
        with transaction.atomic():
            p = Project.objects.select_for_update(no_key=True).get(id=id)
            authorize(request.user, id, "scan:run:dast")
            t = DastTarget.objects.filter(id=data.validated_data["target_id"], project=p).first()
            if t is None:
                raise Http404
            fingerprint = digest(
                {
                    "target_revision": t.revision,
                    **{k: str(v) for k, v in data.validated_data.items()},
                }
            )
            old = DastRun.objects.filter(target=t, idempotency_key=key).first()
            if old:
                if old.request_sha256 != fingerprint or old.created_by_id != request.user.id:
                    raise Conflict()
                return Response(run_data(old))
            if t.auth_ref:
                authorize(request.user, id, "authprofile:use")
            if not ready(t):
                raise serializers.ValidationError("Target requires independent approval")
            validate_openapi(t.openapi, t.origin)
            b = binding(t)
            runner_auth(t, b)
            if t.origin.startswith("https://") and data.validated_data["scanner"] != "zap":
                raise serializers.ValidationError(
                    "HTTPS requires the certificate-verified passive ZAP collector"
                )
            if data.validated_data["mode"] == "scenario" and (
                data.validated_data["scanner"] != "zap"
                or not t.origin.startswith("https://")
                or not scenario_paths(t.openapi)
            ):
                raise serializers.ValidationError(
                    "Scenario requires HTTPS and an approved GET sequence"
                )
            profile = b.get("scanners", {}).get(data.validated_data["scanner"])
            if (
                not profile
                or not profile.get("image")
                or "@sha256:" not in profile["image"]
                or not profile.get("license_reviewed")
            ):
                raise serializers.ValidationError("Scanner profile is not verified")
            if DastRun.objects.filter(
                target__project=p,
                target__network_ref=t.network_ref,
                status__in=["queued", "running"],
            ).exists():
                raise Conflict("Another scan is active for this target")
            from .dast_gates import binding_fingerprint

            r = DastRun.objects.create(
                target=t,
                created_by=request.user,
                target_revision=t.revision,
                scanner=data.validated_data["scanner"],
                profile={
                    **profile,
                    **({"deployment": b["deployment"]} if "deployment" in b else {}),
                    "mode": data.validated_data["mode"],
                    "max_rps": t.max_rps,
                    "openapi_sha256": digest(t.openapi),
                    "binding_sha256": binding_fingerprint(t),
                },
                idempotency_key=key,
                request_sha256=fingerprint,
            )
            AuditEvent.objects.create(
                project=p, actor=request.user, action="dast.queued", resource_id=r.id
            )
        return Response(run_data(r), status=201)


class Cancel(APIView):
    def post(self, request, id, run_id):
        authorize(request.user, id, "scan:run:dast")
        with transaction.atomic():
            p = Project.objects.select_for_update(no_key=True).get(id=id)
            authorize(request.user, id, "scan:run:dast")
            r = DastRun.objects.filter(id=run_id, target__project=p).first()
            if not r:
                raise Http404
            if r.status in {"queued", "running"}:
                r.status = "cancelled"
                r.cancelled_at = timezone.now()
                r.finished_at = timezone.now()
                r.coverage = "partial"
                r.save()
                AuditEvent.objects.create(
                    project=p, actor=request.user, action="dast.cancelled", resource_id=r.id
                )
        return Response(run_data(r))


class Internal(APIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    def dispatch(self, *args, **kwargs):
        with transaction.atomic():
            return super().dispatch(*args, **kwargs)

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        token = request.headers.get("Authorization", "").removeprefix("Bearer ")
        if "run_id" not in kwargs:
            self.runner = authenticate(token, lock=True)
            return
        try:
            claims = signing.loads(token, salt="dast-attempt", max_age=600)
            initial = DastRun.objects.select_related("target").get(id=kwargs["run_id"])
            Project.objects.select_for_update(no_key=True).get(id=initial.target.project_id)
            current = DastRun.objects.get(id=initial.id)
            runner = RunnerIdentity.objects.select_for_update().get(id=current.runner_id)
            r = (
                DastRun.objects.select_for_update(of=("self",))
                .select_related("target")
                .get(id=current.id)
            )
            if (
                not usable(runner)
                or runner.revision != r.runner_revision
                or claims
                != {
                    "run": str(r.id),
                    "runner": str(runner.id),
                    "revision": runner.revision,
                    "target_revision": r.target_revision,
                }
                or (r.status != "running" and not isinstance(self, Complete))
                or r.deadline <= timezone.now()
                or r.target.revision != r.target_revision
                or not ready(r.target)
                or (
                    r.target.auth_ref
                    and (
                        not has_permission(r.created_by, r.target.project, "authprofile:use")
                        or not has_permission(
                            runner.created_by, r.target.project, "authprofile:use"
                        )
                    )
                )
                or r.profile.get("binding_sha256")
                != __import__(
                    "core.dast_gates", fromlist=["binding_fingerprint"]
                ).binding_fingerprint(r.target)
            ):
                raise ValueError()
            self.run, self.runner = r, runner
        except (
            signing.BadSignature,
            ValueError,
            TypeError,
            DastRun.DoesNotExist,
            RunnerIdentity.DoesNotExist,
        ):
            raise AuthenticationFailed("DAST capability expired or revoked") from None


class Lease(Internal):
    def post(self, request):
        if (
            not isinstance(request.data, dict)
            or set(request.data) != {"scanners"}
            or not isinstance(request.data["scanners"], list)
            or any(not isinstance(s, str) for s in request.data["scanners"])
        ):
            raise serializers.ValidationError("Invalid capabilities")
        scanners = set(request.data.get("scanners", []))
        if not scanners or not scanners <= SCANNERS or not scanners <= set(self.runner.scanners):
            raise serializers.ValidationError("Scanner not enrolled")
        # No automatic retry: active DAST may change target state.
        expired = DastRun.objects.filter(
            target__project=self.runner.project, status="running", deadline__lte=timezone.now()
        )
        expired.update(
            status="timed_out",
            coverage="partial",
            diagnostic_code="lease_expired",
            finished_at=timezone.now(),
        )
        r = (
            DastRun.objects.select_for_update(skip_locked=True, of=("self",))
            .filter(target__project=self.runner.project, status="queued", scanner__in=scanners)
            .select_related("target")
            .order_by("created_at")
            .first()
        )
        if r is None:
            return Response(status=204)
        from .dast_gates import binding_fingerprint

        if (
            not ready(r.target)
            or r.target.revision != r.target_revision
            or r.profile.get("binding_sha256") != binding_fingerprint(r.target)
        ):
            r.status = "failed"
            r.diagnostic_code = "target_approval_changed"
            r.finished_at = timezone.now()
            r.save()
            return Response(status=204)
        if r.target.auth_ref and (
            not has_permission(r.created_by, r.target.project, "authprofile:use")
            or not has_permission(self.runner.created_by, r.target.project, "authprofile:use")
        ):
            r.status = "failed"
            r.coverage = "partial"
            r.diagnostic_code = "authprofile_use_denied"
            r.finished_at = timezone.now()
            r.save()
            return Response(status=204)
        b = binding(r.target)
        try:
            auth = runner_auth(r.target, b)
        except serializers.ValidationError:
            r.status = "failed"
            r.coverage = "partial"
            r.diagnostic_code = "target_login_expired"
            r.finished_at = timezone.now()
            r.save()
            return Response(status=204)
        r.status = "running"
        r.runner = self.runner
        r.runner_revision = self.runner.revision
        r.deadline = timezone.now() + timedelta(seconds=300)
        r.save()
        token = signing.dumps(
            {
                "run": str(r.id),
                "runner": str(self.runner.id),
                "revision": self.runner.revision,
                "target_revision": r.target_revision,
            },
            salt="dast-attempt",
        )
        return Response(
            {
                "run_id": str(r.id),
                "capability": token,
                "deadline": r.deadline.isoformat(),
                "origin": r.target.origin,
                "profile": r.profile,
                "scanner": r.scanner,
                "network": b["network"],
                "target_container": b["target_container"],
                "auth": auth,
                "openapi": r.target.openapi,
                **(
                    {"tls_ca_pem": b["tls_ca_pem"]}
                    if r.target.origin.startswith("https://")
                    else {}
                ),
            }
        )


class State(Internal):
    def post(self, request, run_id):
        return Response({"status": self.run.status, "deadline": self.run.deadline})


class Complete(Internal):
    @transaction.atomic
    def post(self, request, run_id):
        r = self.run
        body = request.data
        if (
            not isinstance(body, dict)
            or set(body) - {"status", "diagnostic_code", "results", "report_sha256", "health"}
            or not isinstance(body.get("status"), str)
            or body.get("status") not in {"completed", "partial", "failed"}
            or not isinstance(body.get("results", []), list)
            or len(body.get("results", [])) > 1000
        ):
            raise serializers.ValidationError("Invalid DAST report envelope")
        health = body.get("health", {})
        if (
            not isinstance(health, dict)
            or set(health)
            - {"status_code", "auth_verified", "latency_ms", "deployment", "scenario"}
            or (
                health
                and (
                    type(health.get("status_code")) is not int
                    or not 100 <= health["status_code"] <= 599
                    or type(health.get("auth_verified")) is not bool
                )
            )
        ):
            raise serializers.ValidationError("Invalid health evidence")
        if "scenario" in health or (
            r.profile.get("mode") == "scenario" and body["status"] in {"completed", "partial"}
        ):
            steps = health.get("scenario")
            paths = scenario_paths(r.target.openapi)
            if (
                r.profile.get("mode") != "scenario"
                or not isinstance(steps, list)
                or not paths
                or len(steps) != len(paths)
                or any(
                    not isinstance(step, dict)
                    or set(step) != {"path", "status"}
                    or step["path"] != path
                    or type(step["status"]) is not int
                    or not 100 <= step["status"] <= 599
                    for step, path in zip(steps, paths)
                )
                or (
                    body["status"] == "completed"
                    and (
                        classify(r.target.openapi).skipped
                        or any(not 200 <= step["status"] < 300 for step in steps)
                    )
                )
            ):
                raise serializers.ValidationError("Invalid ordered scenario evidence")
        expected = r.profile.get("deployment")
        observed = health.get("deployment")
        if "deployment" in health or (expected and body["status"] in {"completed", "partial"}):
            if (
                not expected
                or not isinstance(observed, dict)
                or set(observed) != set(expected) | {"container_id"}
                or any(observed.get(key) != value for key, value in expected.items())
                or not isinstance(observed.get("container_id"), str)
                or not re.fullmatch(r"[a-f0-9]{64}", observed["container_id"])
            ):
                raise serializers.ValidationError("Invalid deployment evidence")
        if "latency_ms" in health and (
            type(health["latency_ms"]) not in {int, float}
            or not 0 <= health["latency_ms"] <= 10000000
        ):
            raise serializers.ValidationError("Invalid latency")
        diagnostic = body.get("diagnostic_code", "")
        if not isinstance(diagnostic, str) or diagnostic not in {
            "",
            "healthcheck_ok",
            "baseline_get_only",
            "scenario_partial",
            "runtime_boundaryerror",
            "runtime_runtimeerror",
            "runtime_valueerror",
            "runtime_urlerror",
            "runtime_httperror",
            "runtime_timeouterror",
            "runtime_oserror",
        }:
            raise serializers.ValidationError("Unknown diagnostic code")
        if body["status"] == "completed" and (
            not health
            or not 200 <= health["status_code"] < 300
            or (r.target.auth_ref and health["auth_verified"] is not True)
        ):
            raise serializers.ValidationError(
                "Completed run requires valid target/auth preflight evidence"
            )
        if (
            body["status"] == "completed"
            and r.profile.get("mode") == "baseline"
            and classify(r.target.openapi).skipped
        ):
            raise serializers.ValidationError(
                "Unsupported OpenAPI operations require partial coverage"
            )
        rows = body.get("results", [])
        if rows and r.profile.get("mode") in {"healthcheck", "scenario"}:
            raise serializers.ValidationError("Health checks cannot produce findings")
        approved_paths = set(classify(r.target.openapi).paths)
        sanitized = []
        auth = runner_auth(r.target, binding(r.target)) if rows else None
        secret = (auth or {}).get("value", "")
        for item in rows:
            if not isinstance(item, dict) or set(item) - {
                "template_id",
                "title",
                "severity",
                "endpoint",
                "method",
                "cwe",
                "description",
                "remediation",
                "matcher",
            }:
                raise serializers.ValidationError("Unexpected report fields")
            if (
                not isinstance(item.get("severity"), str)
                or item.get("severity") not in {"info", "low", "medium", "high", "critical"}
                or not all(
                    isinstance(item.get(k), str) and 0 < len(item[k]) <= 1000
                    for k in ["template_id", "title", "endpoint"]
                )
            ):
                raise serializers.ValidationError("Invalid normalized result")
            try:
                endpoint = urlsplit(item["endpoint"])
            except ValueError:
                raise serializers.ValidationError("Invalid endpoint") from None
            origin = urlsplit(r.target.origin)
            if (
                (endpoint.scheme, endpoint.netloc) != (origin.scheme, origin.netloc)
                or endpoint.query
                or endpoint.fragment
                or (endpoint.path or "/") not in approved_paths
                or endpoint.username
                or endpoint.password
            ):
                raise serializers.ValidationError("Out-of-scope result")
            if (
                any(not isinstance(v, str) or len(v) > 4000 for v in item.values())
                or item.get("method", "GET") != "GET"
            ):
                raise serializers.ValidationError("Only bounded GET baseline evidence is supported")
            try:
                if any("\x00" in v for v in item.values()):
                    raise ValueError()
                for value in item.values():
                    value.encode("utf-8", errors="strict")
            except (ValueError, UnicodeError):
                raise serializers.ValidationError("Invalid result text") from None
            sanitized.append(
                {k: v.replace(secret, "[REDACTED]") if secret else v for k, v in item.items()}
            )
        finalized = digest(
            {
                "results": sanitized,
                "health": health,
                "diagnostic_code": diagnostic,
                "status": body["status"],
            }
        )
        if r.finished_at:
            if r.finalize_sha256 != finalized:
                raise Conflict("DAST result already finalized")
            return Response(run_data(r))
        for item in sanitized:
            fingerprint = digest(
                {
                    "target": str(r.target_id),
                    "revision": r.target_revision,
                    "auth_ref": r.target.auth_ref,
                    "scanner": r.scanner,
                    "template": item["template_id"],
                    "method": item.get("method", "GET"),
                    "endpoint": item["endpoint"],
                }
            )
            finding, _ = Finding.objects.get_or_create(
                project=r.target.project,
                fingerprint=fingerprint,
                fingerprint_version="dast-v1",
                defaults={
                    "title": item["title"][:200],
                    "rule_id": item["template_id"][:200],
                    "path": item["endpoint"],
                    "severity": item["severity"],
                },
            )
            levels = {"unknown": -1, "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
            if levels.get(item["severity"], -1) > levels.get(finding.severity, -1):
                finding.severity = item["severity"]
            if finding.status == "resolved":
                finding.status = "reopened"
                finding.triage_revision += 1
                AuditEvent.objects.create(
                    project=r.target.project,
                    actor=r.created_by,
                    action="dast.finding_reopened",
                    resource_id=finding.id,
                )
            finding.save()
            DastOccurrence.objects.get_or_create(
                run=r,
                finding=finding,
                defaults={
                    "template_id": item["template_id"][:200],
                    "endpoint": item["endpoint"],
                    "method": item.get("method", "GET")[:10],
                    "cwe": item.get("cwe", "")[:30],
                    "description": item.get("description", "")[:2000],
                    "remediation": item.get("remediation", "")[:2000],
                    "evidence": {
                        "severity": item["severity"],
                        "title": item["title"],
                        "profile_sha256": digest(r.profile),
                        "matcher": item.get("matcher", "")[:200],
                        "deployment_provenance": "image_revision_observed"
                        if observed
                        else "unknown",
                        **({"deployment": observed} if observed else {}),
                    },
                },
            )
        r.status = body["status"]
        r.coverage = "complete" if r.status == "completed" else "partial"
        r.diagnostic_code = diagnostic
        r.finished_at = timezone.now()
        r.health = health
        r.report_sha256 = digest(sanitized)
        r.finalize_sha256 = finalized
        r.save()
        AuditEvent.objects.create(
            project=r.target.project,
            actor=r.created_by,
            action="dast.finished",
            resource_id=r.id,
        )
        return Response(run_data(r))


def reap_expired():
    ids = list(
        DastRun.objects.filter(status="running", deadline__lte=timezone.now()).values_list(
            "id", "target__project_id"
        )[:100]
    )
    for run_id, project_id in ids:
        with transaction.atomic():
            p = (
                Project.objects.select_for_update(skip_locked=True, no_key=True)
                .filter(id=project_id)
                .first()
            )
            if p is None:
                continue
            row = (
                DastRun.objects.select_for_update(skip_locked=True)
                .filter(id=run_id, status="running", deadline__lte=timezone.now())
                .first()
            )
            if row:
                row.status = "timed_out"
                row.coverage = "partial"
                row.diagnostic_code = "lease_expired"
                row.finished_at = timezone.now()
                row.save()
                AuditEvent.objects.create(
                    project=p, actor=row.created_by, action="dast.timed_out", resource_id=row.id
                )
