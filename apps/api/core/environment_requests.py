"""User requests have no network capability until an independent scope decision."""

import copy
import ipaddress
from urllib.parse import urlsplit

from django.db import transaction
from django.shortcuts import get_object_or_404
from django.utils import timezone
from rest_framework import serializers
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response
from rest_framework.views import APIView

from . import dast
from . import environments as envs
from .authorization import authorize
from .dast_models import DastTarget
from .environment_models import Environment, EnvironmentRequest, EnvironmentTemplate


class RequestInput(serializers.Serializer):
    name = serializers.CharField(max_length=200)
    origin = serializers.URLField(max_length=500)
    ownership = serializers.CharField(min_length=3, max_length=4000)
    auth_type = serializers.ChoiceField(
        choices=["none", "bearer", "cookie", "form", "oidc", "api_workflow"], default="none"
    )
    auth_reference = serializers.CharField(max_length=200, allow_blank=True, default="")
    max_rps = serializers.IntegerField(min_value=1, max_value=25, default=5)
    allowed_modes = serializers.ListField(
        child=serializers.ChoiceField(choices=sorted(envs.MODES)), allow_empty=False, max_length=5
    )
    scanners = serializers.ListField(
        child=serializers.ChoiceField(choices=["zap", "nuclei", "nikto"]),
        required=False,
        allow_empty=False,
    )
    scan_options = serializers.JSONField(default=dict)
    openapi = serializers.JSONField(default=dict)

    def validate(self, data):
        if set(self.initial_data) - set(self.fields):
            raise serializers.ValidationError("Unexpected request fields")
        from .dast_scan_options import validate
        data["scan_options"] = validate(data["scan_options"], data.get("scanners", []))
        u = urlsplit(data["origin"])
        try:
            valid_port = 1 <= (u.port or 443) <= 65535
        except ValueError:
            valid_port = False
        if (
            u.scheme not in {"http", "https"}
            or u.username
            or u.password
            or u.query
            or u.fragment
            or u.path not in {"", "/"}
            or not valid_port
        ):
            raise serializers.ValidationError(
                "Supply an HTTP(S) origin without credentials or path"
            )
        data["origin"] = data["origin"].rstrip("/")
        spec = data["openapi"]
        if isinstance(spec, str):
            from .openapi_yaml import parse_openapi_yaml

            spec = parse_openapi_yaml(spec)
        if isinstance(spec, dict) and "item" in spec:
            from .postman import convert

            spec = convert(spec, {}, data["origin"])
        if isinstance(spec, dict) and "x-devard-target-scope" in spec:
            raise serializers.ValidationError("Target boundaries are assigned by the approver")
        data["openapi"] = dast.validate_openapi(spec, data["origin"])
        return data


def output(row):
    return {
        "id": str(row.id),
        "revision": row.revision,
        "status": row.status,
        "created_by": row.created_by.username,
        "configuration": row.configuration,
        "history": row.history,
        "environment_id": str(row.environment_id) if row.environment_id else None,
    }


def event(row, user, action, reason=""):
    row.history.append(
        {
            "actor": user.username,
            "action": action,
            "reason": reason,
            "revision": row.revision,
            "at": timezone.now().isoformat(),
        }
    )
    row.save()
    envs.audit(row.project, user, "environment_request." + action, row.id)


class Requests(APIView):
    def get(self, request, id):
        p = authorize(request.user, id)
        return Response(
            {
                "results": [
                    output(r)
                    for r in EnvironmentRequest.objects.filter(project=p)
                    .select_related("created_by")
                    .order_by("-created_at")
                ]
            }
        )

    def post(self, request, id):
        p = authorize(request.user, id, "target:edit")
        data = RequestInput(data=request.data)
        data.is_valid(raise_exception=True)
        with transaction.atomic():
            row = EnvironmentRequest.objects.create(
                project=p, created_by=request.user, configuration=data.validated_data
            )
            event(row, request.user, "submitted")
        return Response(output(row), status=201)


class Decision(APIView):
    def post(self, request, id, request_id):
        p = authorize(request.user, id, "target:approve")
        with transaction.atomic():
            row = get_object_or_404(
                EnvironmentRequest.objects.select_for_update(), id=request_id, project=p
            )
            if (
                row.status != "pending"
                or request.data.get("revision") != row.revision
                or type(request.data.get("revision")) is not int
            ):
                raise envs.Conflict("Request changed or already decided")
            if row.created_by_id == request.user.id:
                raise PermissionDenied("Independent approval required")
            if set(request.data) - {
                "action",
                "revision",
                "reason",
                "template_id",
                "runner_id",
                "pool_id",
                "auth_ref",
                "allowed_cidrs",
                "target_scope",
            }:
                raise serializers.ValidationError(
                    "The approver cannot modify the requested scenario or scan settings"
                )
            why = envs.reason(request.data)
            action = request.data.get("action")
            if action == "reject":
                row.status = "rejected"
                event(row, request.user, "rejected", why)
                return Response(output(row))
            if action != "assign":
                raise serializers.ValidationError("Choose assign or reject")
            cfg = row.configuration
            payload = {
                k: v
                for k, v in cfg.items()
                if k in {"name", "origin", "max_rps", "allowed_modes", "openapi", "scan_options"}
            }
            payload.update(
                {
                    k: request.data.get(k, "")
                    for k in ["template_id", "runner_id", "pool_id", "auth_ref"]
                }
            )
            if not payload["runner_id"] and not payload["pool_id"]:
                payload["project_runners"] = True
            base_template = get_object_or_404(
                EnvironmentTemplate, project=p, id=payload["template_id"]
            )
            selected = cfg.get("scanners", list(base_template.configuration["scanners"]))
            if not set(selected) <= set(base_template.configuration["scanners"]):
                raise serializers.ValidationError("Policy does not support the requested scanners")
            from .dast_scan_options import check_profiles
            check_profiles(cfg.get("scan_options", {}), base_template.configuration["scanners"])
            narrowed = copy.deepcopy(base_template.configuration)
            narrowed["scanners"] = {k: v for k, v in narrowed["scanners"].items() if k in selected}
            if "allowed_cidrs" in request.data:
                try:
                    nets = request.data["allowed_cidrs"]
                    if not isinstance(nets, list) or not 1 <= len(nets) <= 64:
                        raise ValueError()
                    outer = [ipaddress.ip_network(n) for n in narrowed["allowed_cidrs"]]
                    for n in nets:
                        inner = ipaddress.ip_network(n, strict=True)
                        if not any(
                            inner.version == allowed.version and inner.subnet_of(allowed)
                            for allowed in outer
                        ):
                            raise ValueError()
                    narrowed["allowed_cidrs"] = nets
                except (ValueError, TypeError):
                    raise serializers.ValidationError(
                        "Destination networks must be inside the administrator's network boundaries"
                    ) from None
            if "target_scope" in request.data:
                from services.dast.target_scope import permits, validate

                try:
                    scope = validate(request.data["target_scope"])
                    if (
                        "nuclei" in selected
                        and "baseline" in cfg["allowed_modes"]
                        and not narrowed["scanners"]["nuclei"].get("controlled_baseline")
                    ):
                        raise ValueError(
                            "Nuclei requires a controlled baseline profile for HTTP scope enforcement"
                        )
                    spec = copy.deepcopy(payload.get("openapi", {})) or {
                        "openapi": "3.1.0",
                        "paths": {},
                    }
                    for section in ("x-asoc-workflow", "x-asoc-auth-workflow"):
                        for step in spec.get(section, {}).get("steps", []):
                            import re

                            path = re.sub(
                                r"\{\{[A-Za-z_][A-Za-z0-9_]*\}\}", "parameter", step["path"]
                            )
                            if not permits(scope, step["method"], path):
                                raise ValueError(
                                    "Scenario conflicts with the granted API boundaries; reject it for revision"
                                )
                    spec["x-devard-target-scope"] = scope
                    payload["openapi"] = spec
                except (ValueError, TypeError, KeyError) as error:
                    raise serializers.ValidationError(str(error)) from None
            if narrowed != base_template.configuration:
                target_template = EnvironmentTemplate.objects.create(
                    project=p,
                    name=cfg["name"] + " · согласованная область",
                    mode=base_template.mode,
                    configuration=narrowed,
                    created_by=request.user,
                    reason=why,
                )
                payload["template_id"] = str(target_template.id)
                # A narrowed policy is automatically routed inside this project.
                payload["pool_id"] = ""
                if not payload["runner_id"]:
                    payload["project_runners"] = True
            fields, template, runner, config = envs.parse_environment(p, payload)
            if template.mode != "existing":
                raise serializers.ValidationError("Existing-site policy required")
            auth = next(
                (
                    a
                    for a in envs.auth_metadata(envs.auth_source(template))
                    if a["ref"] == payload["auth_ref"]
                ),
                None,
            )
            if cfg["auth_type"] != "none" and (
                not auth
                or (cfg["auth_type"] != "api_workflow" and auth["type"] != cfg["auth_type"])
            ):
                raise serializers.ValidationError("Assign the requested authentication profile")
            if cfg["auth_type"] == "none" and payload["auth_ref"]:
                raise serializers.ValidationError(
                    "Request must be revised before changing authentication"
                )
            target = DastTarget.objects.create(project=p, created_by=row.created_by, **fields)
            target.network_ref = "environment-" + target.id.hex
            target.save(update_fields=["network_ref"])
            environment = Environment.objects.create(
                target=target,
                template=template,
                runner=runner,
                pool_id=payload.get("pool_id") or None,
                configuration=config,
            )
            envs.record_review(environment, row.created_by, "requested")
            envs.approve_environment(
                request.user, environment, {"revision": target.revision, "reason": why}
            )
            row.environment = environment
            row.status = "assigned"
            event(row, request.user, "assigned_and_scope_approved", why)
        return Response(output(row))
