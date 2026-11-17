"""Project-scoped fingerprint key, delivered only to a live Gitleaks attempt."""

import hashlib
import hmac

from django.conf import settings


def project_key(project_id):
    if len(settings.SECRETS_HMAC_KEY) < 32:
        raise ValueError("Secret fingerprint key is not configured")
    key = hmac.new(
        settings.SECRETS_HMAC_KEY.encode(),
        ("gitleaks-project-v1:" + str(project_id)).encode(),
        hashlib.sha256,
    ).digest()
    return {"key": key.hex(), "key_id": hashlib.sha256(key).hexdigest()}
