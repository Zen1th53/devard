"""User requests have no network capability until an independent scope decision."""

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
from .environment_models import Environment, EnvironmentRequest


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
    openapi = serializers.JSONField(default=dict)

    def validate(self, data):
        if set(self.initial_data) - set(self.fields):
            raise serializers.ValidationError("Unexpected request fields")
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
                if k in {"name", "origin", "max_rps", "allowed_modes", "openapi"}
            }
            payload.update(
                {k: request.data.get(k, "") for k in ["template_id", "runner_id", "pool_id", "auth_ref"]}
            )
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
                target=target, template=template, runner=runner, pool_id=payload.get("pool_id") or None, configuration=config
            )
            envs.record_review(environment, row.created_by, "requested")
            envs.approve_environment(
                request.user, environment, {"revision": target.revision, "reason": why}
            )
            row.environment = environment
            row.status = "assigned"
            event(row, request.user, "assigned_and_scope_approved", why)
        return Response(output(row))
