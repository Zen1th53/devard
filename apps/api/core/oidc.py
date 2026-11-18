"""OIDC authorization-code flow: server-side sessions, PKCE, nonce and verified ID token."""

import hashlib
from urllib.parse import urlparse

from authlib.integrations.base_client.errors import OAuthError
from authlib.integrations.django_client import OAuth
from django.conf import settings
from django.contrib.auth import get_user_model, login
from django.db import transaction
from django.http import HttpResponseRedirect, JsonResponse
from django.views.decorators.http import require_GET
from joserfc.errors import JoseError
from requests import RequestException

from .models import ExternalIdentity


def client():
    issuer = settings.OIDC_ISSUER
    parsed = urlparse(issuer)
    if (
        not issuer
        or not settings.OIDC_CLIENT_ID
        or (
            parsed.scheme != "https"
            and not (
                settings.OIDC_ALLOW_LOCAL_HTTP
                and parsed.scheme == "http"
                and parsed.hostname in {"localhost", "127.0.0.1"}
            )
        )
    ):
        raise ValueError("OIDC issuer is not configured securely")
    oauth = OAuth()
    return oauth.register(
        "keycloak",
        client_id=settings.OIDC_CLIENT_ID,
        client_secret=settings.OIDC_CLIENT_SECRET,
        server_metadata_url=issuer + "/.well-known/openid-configuration",
        client_kwargs={"scope": "openid profile email", "code_challenge_method": "S256"},
    )


@transaction.atomic
def user_for_claims(claims):
    if (
        claims.get("iss") != settings.OIDC_ISSUER
        or not isinstance(claims.get("sub"), str)
        or not claims["sub"]
    ):
        raise ValueError("Invalid identity claims")
    subject = claims["sub"]
    if len(subject) > 255:
        raise ValueError("Invalid subject")
    identity = (
        ExternalIdentity.objects.select_related("user")
        .filter(issuer=claims["iss"], subject=subject)
        .first()
    )
    if identity:
        if not identity.user.is_active:
            raise ValueError("Inactive user")
        return identity.user
    if not settings.OIDC_JIT_PROVISIONING:
        raise ValueError("Identity is not provisioned")
    # Never merge by email or preferred_username: those claims do not prove account ownership.
    digest = hashlib.sha256((claims["iss"] + "\x00" + subject).encode()).hexdigest()
    user = get_user_model().objects.create_user(username="oidc_" + digest, password=None)
    ExternalIdentity.objects.create(user=user, issuer=claims["iss"], subject=subject)
    return user


@require_GET
def begin(request):
    # State and the callback must share an origin so the browser sends the session cookie.
    callback_url = urlparse(settings.OIDC_CALLBACK_URL)
    origin = urlparse(request.build_absolute_uri())
    if (origin.scheme, origin.netloc) != (callback_url.scheme, callback_url.netloc):
        return HttpResponseRedirect(
            callback_url._replace(path=request.path, params="", query="", fragment="").geturl()
        )
    try:
        return client().authorize_redirect(request, settings.OIDC_CALLBACK_URL, prompt="login")
    except (ValueError, RequestException):
        return JsonResponse({"detail": "Identity provider unavailable"}, status=503)


@require_GET
def callback(request):
    try:
        token = client().authorize_access_token(
            request,
            claims_options={"iss": {"essential": True, "values": [settings.OIDC_ISSUER]}},
            leeway=30,
        )
        claims = token.get("userinfo")
        if claims is None:
            raise ValueError("Verified ID token required")
        user = user_for_claims(claims)
        login(request, user, backend="django.contrib.auth.backends.ModelBackend")
        request.session["auth_source"] = "oidc"
        # Access/refresh/ID tokens are not stored in browser or session.
        return HttpResponseRedirect(settings.FRONTEND_URL)
    except (OAuthError, JoseError, ValueError, KeyError, RequestException):
        return JsonResponse({"detail": "OIDC login rejected"}, status=403)
