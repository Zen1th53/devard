"""Explicit fail-closed production settings; local development keeps config.settings."""
# isort: skip_file
import os

from django.core.exceptions import ImproperlyConfigured

from .settings import *  # noqa: F403

# Base settings add the repository root before importing operational modules.
from infra.ops.runtime_policy import validate_runtime  # noqa: E402

try:
    validate_runtime(os.environ)
except ValueError as error:
    raise ImproperlyConfigured(str(error)) from None

SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = False
SECURE_HSTS_PRELOAD = False
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"
MIDDLEWARE = [*MIDDLEWARE, "django.middleware.clickjacking.XFrameOptionsMiddleware"]  # noqa: F405
DATABASES["default"]["OPTIONS"] = {  # noqa: F405
    "sslmode": "verify-full", "sslrootcert": os.environ["PGSSLROOTCERT"],
    "connect_timeout": 10,
}
