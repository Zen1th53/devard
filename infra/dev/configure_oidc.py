"""Prepare a private local Keycloak realm and explicit demo identity bindings."""

import json
import os
import secrets
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)
config_path = ROOT / ".local/dev-env.json"
config = json.loads(config_path.read_text())
config.setdefault("APPSEC_OIDC_CLIENT_SECRET", secrets.token_urlsafe(32))
issuer = "http://127.0.0.1:8180/realms/appsec-local"
config.update(
    {
        "APPSEC_OIDC_ISSUER": issuer,
        "APPSEC_OIDC_CLIENT_ID": "appsec-backend",
        "APPSEC_OIDC_LOCAL_HTTP": "1",
        "APPSEC_OIDC_CALLBACK_URL": "http://127.0.0.1:5173/api/v1/auth/oidc/callback",
    }
)
# Keep local dev login available until the real SSO browser test succeeds.
config_path.write_text(json.dumps(config, indent=2) + "\n")
config_path.chmod(0o600)
realm = {
    "realm": "appsec-local",
    "enabled": True,
    "sslRequired": "none",
    "registrationAllowed": False,
    "loginWithEmailAllowed": False,
    "resetPasswordAllowed": False,
    "clients": [
        {
            "clientId": "appsec-backend",
            "enabled": True,
            "protocol": "openid-connect",
            "publicClient": False,
            "secret": config["APPSEC_OIDC_CLIENT_SECRET"],
            "standardFlowEnabled": True,
            "directAccessGrantsEnabled": False,
            "serviceAccountsEnabled": False,
            "redirectUris": [config["APPSEC_OIDC_CALLBACK_URL"]],
            "webOrigins": ["http://127.0.0.1:5173"],
            "attributes": {
                "pkce.code.challenge.method": "S256",
                "post.logout.redirect.uris": "http://127.0.0.1:5173/",
            },
            "defaultClientScopes": ["profile", "email"],
        }
    ],
    "users": [],
}
subjects = {}
for name in ("developer", "viewer", "owner"):
    subject = str(uuid.uuid5(uuid.NAMESPACE_URL, "appsec-local-demo:" + name))
    subjects[name] = subject
    realm["users"].append(
        {
            "id": subject,
            "username": name,
            "enabled": True,
            "emailVerified": True,
            "firstName": name,
            "lastName": "Demo",
            "email": name + "@appsec.invalid",
            "credentials": [
                {"type": "password", "value": config["APPSEC_DEMO_PASSWORD"], "temporary": False}
            ],
        }
    )
path = ROOT / ".local/identity/keycloak-26.8.2/data/import/appsec-local-realm.json"
path.parent.mkdir(parents=True, exist_ok=True)
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as output:
    json.dump(realm, output)
os.environ.update(config)
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
sys.path.insert(0, str(ROOT / "apps/api"))
import django  # noqa: E402

django.setup()
from core.models import ExternalIdentity  # noqa: E402
from django.contrib.auth import get_user_model  # noqa: E402

for name, subject in subjects.items():
    user = get_user_model().objects.get(username=name)
    identity, created = ExternalIdentity.objects.get_or_create(
        issuer=issuer, subject=subject, defaults={"user": user}
    )
    if identity.user_id != user.id:
        raise RuntimeError("Existing identity binding conflicts with demo provisioning")
print("Local realm and explicit identity bindings prepared; no credentials printed")
