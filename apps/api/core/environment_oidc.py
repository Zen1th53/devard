"""User-initiated environment OIDC sign-in, never an ASOC login or user auto-provisioning."""

import hashlib
import html
import json
import os
import re
import secrets
import tempfile
from datetime import timedelta
from urllib.parse import urlsplit, urlunsplit

from authlib.common.errors import AuthlibBaseError
from authlib.integrations.requests_client import OAuth2Session
from django.conf import settings
from django.db import transaction
from django.http import HttpResponse
from django.utils import timezone
from joserfc.errors import JoseError
from requests import RequestException
from rest_framework import serializers
from rest_framework.response import Response
from rest_framework.views import APIView

from services.dast.oidc_session import (
    discover,
    metadata_url,
    profile_id,
    session_path,
    verify_tokens,
)

from . import dast, environments
from .authorization import has_permission
from .environment_models import EnvironmentOIDCChallenge
from .models import Project

CALLBACK_PATH = "/api/v1/environments/oidc/callback"


def redirect_uri():
    configured = getattr(settings, "ENVIRONMENT_OIDC_CALLBACK_URL", "")
    base = urlsplit(configured or settings.OIDC_CALLBACK_URL)
    if (
        base.username
        or base.password
        or not base.hostname
        or base.query
        or base.fragment
        or (
            base.scheme != "https"
            and not (base.scheme == "http" and base.hostname in {"127.0.0.1", "localhost"})
        )
    ):
        raise serializers.ValidationError(
            "Environment OIDC callback URL is not configured securely"
        )
    if configured and base.path != CALLBACK_PATH:
        raise serializers.ValidationError("Environment OIDC callback path is invalid")
    return urlunsplit((base.scheme, base.netloc, CALLBACK_PATH, "", ""))


def profile(env):
    binding = environments.runtime_binding(env, require_verified=False)
    selected = binding.get("auth", {}).get(env.target.auth_ref, {})
    if (
        selected.get("type") != "oidc"
        or "x-asoc-auth-workflow" in env.target.openapi
        or not env.target.origin.startswith("https://")
    ):
        raise serializers.ValidationError(
            "Select an OIDC credential profile for an HTTPS environment"
        )
    # Validate the configuration without contacting the provider on a status read.
    issuer = selected.get("issuer")
    client = selected.get("client_id")
    subject = selected.get("subject")
    if (
        not isinstance(issuer, str)
        or not isinstance(client, str)
        or not 1 <= len(client) <= 255
        or not isinstance(subject, str)
        or not 1 <= len(subject) <= 255
    ):
        raise serializers.ValidationError(
            "OIDC profile needs issuer, client id and expected subject"
        )
    try:
        metadata_url(issuer, issuer.rstrip("/") + "/.well-known/openid-configuration")
    except ValueError:
        raise serializers.ValidationError("Invalid OIDC issuer configuration") from None
    return binding, selected


def private_session(env, selected, binding, value):
    destination = session_path(
        settings.DAST_CONFIG_PATH, env.target.network_ref, env.target.auth_ref
    )
    payload = {
        **value,
        "binding": profile_id(binding, selected),
        "target_revision": env.target.revision,
        "environment_configuration_sha256": environments.configuration_digest(env),
    }
    with tempfile.NamedTemporaryFile(dir=destination.parent, mode="w", delete=False) as output:
        path = output.name
        os.fchmod(output.fileno(), 0o600)
        json.dump(payload, output)
    os.replace(path, destination)


class Session(APIView):
    def get(self, request, id, target_id):
        env = environments.get_env(request.user, id, target_id)
        configured = False
        selected = {}
        valid = False
        expires = None
        try:
            binding, selected = profile(env)
            configured = True
            resolved = dast.runner_auth(env.target, binding)
            valid = True
            expires = resolved["expires_at"]
        except (serializers.ValidationError, KeyError):
            pass
        response = Response(
            {
                "configured": configured,
                "can_login": configured
                and (env.template.mode != "existing" or environments.scope_approved(env))
                and has_permission(request.user, env.target.project, "authprofile:use"),
                "redirect_uri": redirect_uri(),
                "session_valid": valid,
                "expires_at": expires,
                "auth_ref": env.target.auth_ref,
                "issuer": selected.get("issuer"),
                "client_id": selected.get("client_id"),
            }
        )
        response["Cache-Control"] = "no-store"
        return response


class Begin(APIView):
    def post(self, request, id, target_id):
        env = environments.get_env(request.user, id, target_id, "authprofile:use")
        if (
            not isinstance(request.data, dict)
            or set(request.data) != {"revision"}
            or type(request.data.get("revision")) is not int
            or request.data["revision"] != env.target.revision
        ):
            raise serializers.ValidationError("The current environment revision is required")
        if env.template.mode == "existing" and not environments.scope_approved(env):
            raise serializers.ValidationError("Approve the destination before starting OIDC login")
        binding, selected = profile(env)
        callback = redirect_uri()
        try:
            issuer, client_id, authorization, _, _ = discover(selected)
        except (ValueError, KeyError, TypeError, RequestException):
            raise serializers.ValidationError(
                "Environment identity provider unavailable or untrusted"
            ) from None
        verifier = secrets.token_urlsafe(64)
        nonce = secrets.token_urlsafe(32)
        state = secrets.token_urlsafe(32)
        oauth = OAuth2Session(
            client_id,
            scope="openid",
            redirect_uri=callback,
            token_endpoint_auth_method="none",
            code_challenge_method="S256",
        )
        url, _ = oauth.create_authorization_url(
            authorization, state=state, nonce=nonce, code_verifier=verifier, prompt="login"
        )
        if not request.session.session_key:
            request.session.create()
        now = timezone.now()
        with transaction.atomic():
            Project.objects.select_for_update(no_key=True).get(pk=id)
            env = environments.get_env(request.user, id, target_id, "authprofile:use")
            # Recheck after provider discovery; no previous configuration may authorize a new revision.
            fresh_binding, fresh_selected = profile(env)
            if (
                env.target.revision != request.data["revision"]
                or fresh_selected != selected
                or fresh_binding != binding
            ):
                raise serializers.ValidationError(
                    "Environment configuration changed; start sign-in again"
                )
            EnvironmentOIDCChallenge.objects.filter(
                environment=env, created_by=request.user, consumed_at__isnull=True
            ).update(consumed_at=now, verifier="", nonce="")
            row = EnvironmentOIDCChallenge.objects.create(
                environment=env,
                created_by=request.user,
                target_revision=env.target.revision,
                configuration_sha256=environments.configuration_digest(env),
                state_sha256=hashlib.sha256(state.encode()).hexdigest(),
                browser_sha256=hashlib.sha256(request.session.session_key.encode()).hexdigest(),
                verifier=verifier,
                nonce=nonce,
                redirect_uri=callback,
                expires_at=now + timedelta(minutes=5),
            )
            environments.audit(env.target.project, request.user, "environment.oidc_started", row.id)
        response = Response(
            {
                "authorization_url": url,
                "redirect_uri": callback,
                "expires_at": int(row.expires_at.timestamp()),
            }
        )
        response["Cache-Control"] = "no-store"
        return response


def callback_page(ok):
    title = "Вход в окружение выполнен" if ok else "Вход в окружение отклонён"
    text = (
        "Вернитесь в ASOC и запустите проверку подключения. Эту вкладку можно закрыть."
        if ok
        else "Сессия входа устарела, конфигурация изменилась или провайдер не подтвердил ожидаемого пользователя. Начните вход заново в ASOC."
    )
    response = HttpResponse(
        '<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="referrer" content="no-referrer"><title>'
        + title
        + "</title><body><h1>"
        + title
        + "</h1><p>"
        + text
        + '</p><a href="'
        + html.escape(settings.FRONTEND_URL, quote=True)
        + '">Вернуться в ASOC</a></body></html>',
        status=200 if ok else 403,
    )
    response["Cache-Control"] = "no-store"
    response["Referrer-Policy"] = "no-referrer"
    response["Content-Security-Policy"] = (
        "default-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    )
    return response


class Callback(APIView):
    def get(self, request):
        state = request.query_params.get("state", "")
        code = request.query_params.get("code", "")
        if len(request.query_params.getlist("state")) != 1 or not re.fullmatch(
            r"[A-Za-z0-9_-]{43}", state
        ):
            return callback_page(False)
        row = (
            EnvironmentOIDCChallenge.objects.filter(
                state_sha256=hashlib.sha256(state.encode()).hexdigest()
            )
            .select_related("environment__target__project")
            .first()
        )
        if row is None:
            return callback_page(False)
        try:
            with transaction.atomic():
                Project.objects.select_for_update(no_key=True).get(
                    pk=row.environment.target.project_id
                )
                row = EnvironmentOIDCChallenge.objects.select_for_update().get(pk=row.id)
                env = environments.get_env(
                    request.user,
                    row.environment.target.project_id,
                    row.environment_id,
                    "authprofile:use",
                )
                if (
                    (env.template.mode == "existing" and not environments.scope_approved(env))
                    or row.consumed_at
                    or row.expires_at <= timezone.now()
                    or row.created_by_id != request.user.id
                    or not request.session.session_key
                    or row.browser_sha256
                    != hashlib.sha256(request.session.session_key.encode()).hexdigest()
                    or row.target_revision != env.target.revision
                    or row.configuration_sha256 != environments.configuration_digest(env)
                    or row.redirect_uri != redirect_uri()
                ):
                    raise ValueError("Stale login")
                verifier, nonce = row.verifier, row.nonce
                row.consumed_at = timezone.now()
                row.verifier = ""
                row.nonce = ""
                row.save(update_fields=["consumed_at", "verifier", "nonce"])
                binding, selected = profile(env)
            if (
                len(request.query_params.getlist("code")) != 1
                or not 1 <= len(code) <= 4096
                or "error" in request.query_params
            ):
                raise ValueError("Provider declined login")
            _, client_id, _, endpoint, jwks = discover(selected)
            oauth = OAuth2Session(
                client_id,
                scope="openid",
                redirect_uri=row.redirect_uri,
                token_endpoint_auth_method="none",
                code_challenge_method="S256",
            )
            tokens = oauth.fetch_token(
                endpoint,
                code=code,
                code_verifier=verifier,
                grant_type="authorization_code",
                timeout=10,
                allow_redirects=False,
            )
            value = verify_tokens(tokens, selected, nonce, jwks)
            with transaction.atomic():
                Project.objects.select_for_update(no_key=True).get(pk=env.target.project_id)
                env = environments.get_env(
                    request.user, env.target.project_id, env.target_id, "authprofile:use"
                )
                if (
                    row.target_revision != env.target.revision
                    or row.configuration_sha256 != environments.configuration_digest(env)
                ):
                    raise ValueError("Changed environment")
                binding, selected = profile(env)
                private_session(env, selected, binding, value)
                environments.audit(
                    env.target.project, request.user, "environment.oidc_authenticated", row.id
                )
            return callback_page(True)
        except (
            AuthlibBaseError,
            JoseError,
            RequestException,
            ValueError,
            KeyError,
            TypeError,
            OSError,
            serializers.ValidationError,
        ):
            return callback_page(False)
