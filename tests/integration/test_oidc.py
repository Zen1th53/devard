import pytest
from core.models import ExternalIdentity
from core.oidc import user_for_claims
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

pytestmark = pytest.mark.django_db


@pytest.fixture
def oidc(settings):
    settings.OIDC_ISSUER = "http://127.0.0.1:8180/realms/test"
    settings.OIDC_CLIENT_ID = "test-client"
    settings.OIDC_CLIENT_SECRET = "test-secret"
    settings.OIDC_ALLOW_LOCAL_HTTP = True
    settings.OIDC_JIT_PROVISIONING = False
    return settings


def test_only_explicit_issuer_subject_mapping_can_use_existing_user(oidc):
    owner = get_user_model().objects.create_user(username="owner")
    ExternalIdentity.objects.create(user=owner, issuer=oidc.OIDC_ISSUER, subject="real-subject")
    assert user_for_claims({"iss": oidc.OIDC_ISSUER, "sub": "real-subject"}).id == owner.id
    with pytest.raises(ValueError):
        user_for_claims({"iss": oidc.OIDC_ISSUER, "sub": "attacker", "preferred_username": "owner"})
    with pytest.raises(ValueError):
        user_for_claims({"iss": "https://wrong.invalid", "sub": "real-subject"})
    owner.is_active = False
    owner.save()
    with pytest.raises(ValueError):
        user_for_claims({"iss": oidc.OIDC_ISSUER, "sub": "real-subject"})


def test_jit_creates_unprivileged_unusable_password_account_without_email_merge(oidc):
    oidc.OIDC_JIT_PROVISIONING = True
    existing = get_user_model().objects.create_user(username="owner", email="same@example.invalid")
    user = user_for_claims(
        {
            "iss": oidc.OIDC_ISSUER,
            "sub": "new",
            "email": existing.email,
            "preferred_username": "owner",
        }
    )
    assert user.id != existing.id
    assert not user.has_usable_password()
    assert not user.membership_set.exists()
    assert not user.is_staff and not user.is_superuser


def test_callback_rejects_unsolicited_state_without_login(oidc):
    client = APIClient()
    response = client.get("/api/v1/auth/oidc/callback?state=forged&code=not-real")
    assert response.status_code == 403
    assert not client.get("/api/v1/session").data["authenticated"]


def test_login_normalizes_origin_before_creating_oidc_state(oidc, monkeypatch):
    from core import oidc as module

    oidc.OIDC_CALLBACK_URL = "http://127.0.0.1:5173/api/v1/auth/oidc/callback"
    calls = []

    class Provider:
        def authorize_redirect(self, request, callback, **kwargs):
            from django.http import HttpResponseRedirect

            calls.append((request.get_host(), callback))
            request.session["test_oidc_state"] = "created-on-canonical-host"
            return HttpResponseRedirect("https://identity.example/authorize")

    monkeypatch.setattr(module, "client", lambda: Provider())
    client = APIClient()
    response = client.get(
        "/api/v1/auth/oidc/login?next=https://untrusted.invalid", HTTP_HOST="localhost:5173"
    )
    assert response.status_code == 302
    assert response["Location"] == "http://127.0.0.1:5173/api/v1/auth/oidc/login"
    assert not calls and "test_oidc_state" not in client.session
    response = client.get("/api/v1/auth/oidc/login", HTTP_HOST="127.0.0.1:5173")
    assert response["Location"] == "https://identity.example/authorize"
    assert calls == [("127.0.0.1:5173", oidc.OIDC_CALLBACK_URL)]
    assert client.session["test_oidc_state"] == "created-on-canonical-host"


def test_oidc_mode_disables_local_password_endpoint(oidc):
    oidc.AUTH_MODE = "oidc"
    get_user_model().objects.create_user(username="owner", password="demo-test-password")
    response = APIClient().post(
        "/api/v1/session/login", {"username": "owner", "password": "demo-test-password"}
    )
    assert response.status_code == 403


def test_oidc_mode_rejects_preexisting_local_sessions(oidc):
    oidc.AUTH_MODE = "oidc"
    user = get_user_model().objects.create_user(username="legacy")
    client = APIClient()
    client.force_login(user)
    assert client.get("/api/v1/projects").status_code == 403
    session = client.session
    session["auth_source"] = "oidc"
    session.save()
    assert client.get("/api/v1/projects").status_code == 200
