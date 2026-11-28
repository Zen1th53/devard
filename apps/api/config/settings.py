"""Local stage-0 configuration. No automatic SQLite fallback."""

import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(BASE_DIR))
SECRET_KEY = os.environ.get("APPSEC_SECRET_KEY", "local-demo-only-never-use-in-production")
DEBUG = False
ALLOWED_HOSTS = os.environ.get("APPSEC_ALLOWED_HOSTS", "localhost,127.0.0.1,testserver").split(",")
INSTALLED_APPS = [
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "rest_framework",
    "core",
]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
]
ROOT_URLCONF = "config.urls"
ASGI_APPLICATION = "config.asgi.application"
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": os.environ.get("POSTGRES_DB", "appsec"),
        "USER": os.environ.get("POSTGRES_USER", "appsec"),
        "PASSWORD": os.environ.get("POSTGRES_PASSWORD", "local-demo-only"),
        "HOST": os.environ.get("POSTGRES_HOST", "127.0.0.1"),
        "PORT": os.environ.get("POSTGRES_PORT", "5432"),
    }
}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
USE_TZ = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = os.environ.get("APPSEC_SECURE_COOKIES", "0") == "1"
CSRF_COOKIE_SECURE = SESSION_COOKIE_SECURE
DATA_UPLOAD_MAX_MEMORY_SIZE = 1024 * 1024
FILE_UPLOAD_MAX_MEMORY_SIZE = 1024 * 1024
ARTIFACT_ROOT = Path(os.environ.get("APPSEC_ARTIFACT_ROOT", BASE_DIR / ".local/artifacts"))
REST_FRAMEWORK = {
    "EXCEPTION_HANDLER": "core.authentication.exception_handler",
    "DEFAULT_AUTHENTICATION_CLASSES": ["core.authentication.PlatformSessionAuthentication"],
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
}
FILE_UPLOAD_HANDLERS = [
    "core.uploads.BoundedUploadHandler",
    "django.core.files.uploadhandler.MemoryFileUploadHandler",
    "django.core.files.uploadhandler.TemporaryFileUploadHandler",
]
SCANNER_PROFILE = os.environ.get("APPSEC_SCANNER_PROFILE", "")
ORCHESTRATION = os.environ.get("APPSEC_ORCHESTRATION", "legacy")
TEMPORAL_ADDRESS = os.environ.get("APPSEC_TEMPORAL_ADDRESS", "127.0.0.1:7233")
TEMPORAL_NAMESPACE = os.environ.get("APPSEC_TEMPORAL_NAMESPACE", "default")
RUNNER_TOKEN = os.environ.get("APPSEC_RUNNER_TOKEN", "")
# Explicit deployment auth mode. Local credentials are the default; OIDC-only mode is an explicit choice.
AUTH_MODE = os.environ.get("APPSEC_AUTH_MODE", "local")
OIDC_ISSUER = os.environ.get("APPSEC_OIDC_ISSUER", "").rstrip("/")
OIDC_CLIENT_ID = os.environ.get("APPSEC_OIDC_CLIENT_ID", "")
OIDC_CLIENT_SECRET = os.environ.get("APPSEC_OIDC_CLIENT_SECRET", "")
OIDC_CALLBACK_URL = os.environ.get(
    "APPSEC_OIDC_CALLBACK_URL", "http://127.0.0.1:5173/api/v1/auth/oidc/callback"
)
OIDC_ALLOW_LOCAL_HTTP = os.environ.get("APPSEC_OIDC_LOCAL_HTTP", "0") == "1"
OIDC_JIT_PROVISIONING = os.environ.get("APPSEC_OIDC_JIT", "0") == "1"
FRONTEND_URL = os.environ.get("APPSEC_FRONTEND_URL", "http://127.0.0.1:5173/")
ENVIRONMENT_OIDC_CALLBACK_URL = os.environ.get("APPSEC_ENVIRONMENT_OIDC_CALLBACK_URL", "")

SESSION_COOKIE_AGE = int(os.environ.get("APPSEC_SESSION_TTL_SECONDS", "3600"))
STORAGE_BACKEND = os.environ.get("APPSEC_STORAGE_BACKEND", "local")
S3_ENDPOINT = os.environ.get("APPSEC_S3_ENDPOINT", "")
S3_BUCKET = os.environ.get("APPSEC_S3_BUCKET", "appsec-artifacts")
S3_ACCESS_KEY = os.environ.get("APPSEC_S3_ACCESS_KEY", "")
S3_SECRET_KEY = os.environ.get("APPSEC_S3_SECRET_KEY", "")
S3_LOCAL_HTTP = os.environ.get("APPSEC_S3_LOCAL_HTTP", "0") == "1"

GITLEAKS_PROFILE = os.environ.get("APPSEC_GITLEAKS_PROFILE", "")
SECRETS_HMAC_KEY = os.environ.get("APPSEC_SECRETS_HMAC_KEY", "")

SYFT_PROFILE = os.environ.get("APPSEC_SYFT_PROFILE", "")
GRYPE_PROFILE = os.environ.get("APPSEC_GRYPE_PROFILE", "")
GITLAB_CONFIG_PATH = Path(os.environ.get("APPSEC_GITLAB_CONFIG", BASE_DIR / ".local/gitlab.json"))
# Only for explicit integration fixtures on loopback; never a general HTTP bypass.
GITLAB_LOCAL_HTTP = os.environ.get("APPSEC_GITLAB_LOCAL_HTTP", "0") == "1"

# Merge credentials are independent from read-only source credentials.
GITLAB_MERGE_CONFIG_PATH = Path(
    os.environ.get("APPSEC_GITLAB_MERGE_CONFIG", BASE_DIR / ".local/gitlab-merge.json")
)

RUNNER_ALLOW_LEGACY_BOOTSTRAP = os.environ.get("APPSEC_RUNNER_ALLOW_LEGACY_BOOTSTRAP", "0") == "1"

DAST_CONFIG_PATH = Path(os.environ.get("APPSEC_DAST_CONFIG", BASE_DIR / ".local/dast.json"))

CSRF_TRUSTED_ORIGINS = [v for v in os.environ.get("APPSEC_CSRF_TRUSTED_ORIGINS", "").split(",") if v]
if os.environ.get("APPSEC_TRUST_PROXY") == "1":
    SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

SOURCE_CHECK_PROJECT_IDS = set(os.environ.get("APPSEC_SOURCE_CHECK_PROJECT_IDS", "").split(","))
OSV_PROFILE = os.environ.get('APPSEC_OSV_PROFILE', '')
CHECKOV_PROFILE = os.environ.get('APPSEC_CHECKOV_PROFILE', '')
TRIVY_PROFILE = os.environ.get("APPSEC_TRIVY_PROFILE", "")

TRIVY_PROJECT_IDS = {v for v in os.environ.get("APPSEC_TRIVY_PROJECT_IDS", "").split(",") if v}

CODEQL_PERSONAL_OWNER = os.environ.get("APPSEC_CODEQL_PERSONAL_OWNER", "")
CODEQL_PERSONAL_PROJECTS = set(os.environ.get("APPSEC_CODEQL_PERSONAL_PROJECTS", "").split(",")) - {""}

CODEQL_CI_PROJECTS = {
    value.strip()
    for value in os.environ.get("APPSEC_CODEQL_CI_PROJECTS", "").split(",")
    if value.strip()
}
if "all-private" in CODEQL_CI_PROJECTS and len(CODEQL_CI_PROJECTS) != 1:
    raise ValueError("Use all-private alone or specify project UUIDs in APPSEC_CODEQL_CI_PROJECTS")
