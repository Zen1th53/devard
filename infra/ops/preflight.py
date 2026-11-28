"""Validate an operator deployment manifest and materialize private runtime config.

No service is published or restarted. --probe explicitly checks deployed HTTPS
readiness and OIDC discovery; without it this is configuration validation only.
"""

import argparse
import ipaddress
import json
import re
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from infra.ops.common import private_json, private_text, write_private


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def stable_https(value, *, origin=False):
    if (
        not isinstance(value, str)
        or not value.isascii()
        or any(c.isspace() or ord(c) < 32 or c in "\\{}" for c in value)
    ):
        raise ValueError("HTTPS URL required")
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Stable HTTPS URL without credentials/query required")
    if (
        len(parsed.hostname) > 253
        or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in parsed.hostname.split(".")
        )
        or parsed.port == 0
    ):
        raise ValueError("Invalid DNS name or HTTPS port")
    try:
        ipaddress.ip_address(parsed.hostname)
    except ValueError:
        pass
    else:
        raise ValueError("Use stable DNS instead of an IP literal")
    if (
        parsed.hostname == "localhost"
        or parsed.hostname.endswith((".localhost", ".local"))
        or "." not in parsed.hostname
    ):
        raise ValueError("Loopback/development hostname is not a production origin")
    if origin and parsed.path not in {"", "/"}:
        raise ValueError("Origin cannot contain a path")
    return value.rstrip("/")


def secret(path, min_length=1):
    value = private_text(path).strip()
    if len(value) < min_length or any(c in value for c in "\r\n\x00"):
        raise ValueError("Secret reference has invalid content")
    return value


def validate(config):
    expected = {
        "public_origin",
        "secret_key_file",
        "fingerprint_key_file",
        "postgres",
        "s3",
        "gitlab",
        "temporal_address",
        "temporal_namespace",
        "scanner_profiles",
        "secure_cookies",
        "runner_allow_legacy_bootstrap",
    }
    if (
        not isinstance(config, dict)
        or not expected <= set(config)
        or set(config) - expected - {"service_secret_files", "trivy_project_ids", "source_check_project_ids", "codeql_ci_projects", "auth_mode", "oidc"}
    ):
        raise ValueError("Unexpected or missing deployment manifest fields")
    if config["secure_cookies"] is not True or config["runner_allow_legacy_bootstrap"] is not False:
        raise ValueError("Secure cookies required; shared runner bootstrap must be disabled")
    origin = stable_https(config["public_origin"], origin=True)
    mode = config.get("auth_mode", "local")
    if mode not in {"local", "oidc"}:
        raise ValueError("Unsupported authentication mode")
    oidc = config.get("oidc")
    if mode == "oidc" and not oidc:
        raise ValueError("SSO-only mode requires OIDC configuration")
    issuer = stable_https(oidc["issuer"]) if oidc else ""
    postgres = config["postgres"]
    s3 = config["s3"]
    gitlab = config["gitlab"]
    endpoint = stable_https(s3["endpoint"], origin=True)
    stable_https(gitlab["origin"], origin=True)
    if postgres["sslmode"] != "verify-full":
        raise ValueError("Postgres requires verify-full TLS")
    root_ca = Path(postgres["root_ca_file"])
    if not root_ca.is_file() or root_ca.is_symlink():
        raise ValueError("Postgres CA certificate reference required")
    if oidc and (not isinstance(oidc["client_id"], str) or not oidc["client_id"]):
        raise ValueError("OIDC client ID required")
    for key in ["host", "database", "user"]:
        if (
            not isinstance(postgres[key], str)
            or not postgres[key]
            or any(c in postgres[key] for c in "\r\n\x00")
        ):
            raise ValueError("Invalid Postgres connection metadata")
    port = postgres.get("port", 5432)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid Postgres port")
    if not isinstance(s3["bucket"], str) or not 3 <= len(s3["bucket"]) <= 63:
        raise ValueError("Invalid artifact bucket")
    for name in ["source_config_file", "merge_config_file"]:
        value = private_json(gitlab[name])
        if not isinstance(value, dict):
            raise ValueError("GitLab config must be an object")
        # The credential file remains separate and is never copied to a runner.
        for instance in value.get("instances", {}).values():
            stable_https(instance["url"], origin=True)
    temporal = config["temporal_address"]
    if not isinstance(temporal, str) or "\n" in temporal or ":" not in temporal:
        raise ValueError("Temporal service address required")
    profiles = config["scanner_profiles"]
    mandatory = {"semgrep", "gitleaks", "syft", "grype"}
    if not isinstance(profiles, dict) or not mandatory <= profiles.keys() <= mandatory | {"trivy", "osv", "checkov"}:
        raise ValueError("Unsupported or missing static scanner profiles")
    source_projects = config.get("source_check_project_ids", [])
    if (not isinstance(source_projects, list) or len(set(source_projects)) != len(source_projects)
            or any(not isinstance(p, str) or str(uuid.UUID(p)) != p for p in source_projects)):
        raise ValueError("Source scanner scopes must be distinct project UUIDs")
    if bool(source_projects) != ({"osv", "checkov"} <= profiles.keys()) or (bool({"osv", "checkov"} & profiles.keys()) and not source_projects):
        raise ValueError("OSV and Checkov require both profiles and explicit project scopes")
    codeql_projects = config.get("codeql_ci_projects", [])
    if codeql_projects != ["all-private"] and (
        not isinstance(codeql_projects, list) or len(set(codeql_projects)) != len(codeql_projects)
        or any(not isinstance(p, str) or str(uuid.UUID(p)) != p for p in codeql_projects)
    ):
        raise ValueError("CodeQL scopes must be project UUIDs or all-private alone")
    trivy_projects = config.get("trivy_project_ids", [])
    if not isinstance(trivy_projects, list) or any(
        not isinstance(project, str) or str(uuid.UUID(project)) != project
        for project in trivy_projects
    ):
        raise ValueError("Trivy project scopes must be canonical UUIDs")
    if len(set(trivy_projects)) != len(trivy_projects) or bool(trivy_projects) != (
        "trivy" in profiles
    ):
        raise ValueError("Trivy requires a pinned profile and distinct explicit project scopes")
    for scanner, path in profiles.items():
        profile_path = Path(path)
        if not profile_path.is_file() or profile_path.is_symlink():
            raise ValueError("Scanner profile reference must be a regular file")
        profile = json.loads(profile_path.read_text())
        if (
            not re.fullmatch(r"[^\s]+@sha256:[a-f0-9]{64}", profile.get("image", ""))
            or profile.get("license_reviewed") is not True
        ):
            raise ValueError("Pinned reviewed scanner image required")
        if not profile.get("scanner_version") or not re.fullmatch(
            r"[a-f0-9]{64}", profile.get("rules_sha256", "")
        ):
            raise ValueError("Scanner version and pinned rules digest required")
        if scanner == "trivy" and (
            profile.get("database_schema") != "2"
            or not re.fullmatch(
                r"ghcr\.io/aquasecurity/trivy-db@sha256:[a-f0-9]{64}",
                profile.get("database_source", ""),
            )
        ):
            raise ValueError("Trivy requires the pinned schema-2 database source")
        if scanner in {"grype", "trivy"}:
            built = datetime.fromisoformat(profile["database_built_at"].replace("Z", "+00:00"))
            if built.tzinfo is None or not datetime.now(timezone.utc) - timedelta(
                hours=72
            ) <= built <= datetime.now(timezone.utc):
                raise ValueError(f"{scanner} database provenance is stale or invalid")
            if not re.fullmatch(r"[a-f0-9]{64}", profile.get("database_sha256", "")):
                raise ValueError(f"Pinned {scanner} database digest required")
    if not isinstance(config["temporal_namespace"], str) or not config["temporal_namespace"]:
        raise ValueError("Explicit Temporal namespace required")
    service_env = {}
    optional_services = config.get("service_secret_files", {})
    service_keys = {
        "dast_config": "APPSEC_DAST_CONFIG",
        "issue_tracker_config": "APPSEC_TRACKER_CONFIG",
        "jira_config": "APPSEC_JIRA_CONFIG",
        "sonar_config": "APPSEC_SONAR_CONFIG",
    }
    if not isinstance(optional_services, dict) or set(optional_services) - service_keys.keys():
        raise ValueError("Invalid optional service secret references")
    for name, path in optional_services.items():
        private_json(path)
        service_env[service_keys[name]] = str(Path(path))
    if trivy_projects:
        service_env["APPSEC_TRIVY_PROJECT_IDS"] = ",".join(trivy_projects)
        service_env["APPSEC_TRIVY_PROFILE"] = str(profiles["trivy"])
    if source_projects:
        service_env["APPSEC_SOURCE_CHECK_PROJECT_IDS"] = ",".join(source_projects)
        for scanner in ("osv", "checkov"):
            service_env["APPSEC_" + scanner.upper() + "_PROFILE"] = str(profiles[scanner])
    if codeql_projects:
        service_env["APPSEC_CODEQL_CI_PROJECTS"] = ",".join(codeql_projects)
    return {
        **service_env,
        "DJANGO_SETTINGS_MODULE": "config.production",
        "APPSEC_ALLOWED_HOSTS": urlsplit(origin).hostname,
        "APPSEC_FRONTEND_URL": origin + "/",
        "APPSEC_AUTH_MODE": mode,
        "APPSEC_SECURE_COOKIES": "1",
        "APPSEC_TRUST_PROXY": "1",
        "APPSEC_CSRF_TRUSTED_ORIGINS": origin,
        "APPSEC_SECRET_KEY": secret(config["secret_key_file"], 50),
        "APPSEC_SECRETS_HMAC_KEY": secret(config["fingerprint_key_file"], 50),
        "APPSEC_OIDC_ISSUER": issuer,
        "APPSEC_OIDC_CLIENT_ID": oidc["client_id"] if oidc else "",
        "APPSEC_OIDC_CLIENT_SECRET": secret(oidc["client_secret_file"]) if oidc else "",
        "APPSEC_OIDC_CALLBACK_URL": origin + "/api/v1/auth/oidc/callback",
        "APPSEC_OIDC_LOCAL_HTTP": "0",
        "APPSEC_RUNNER_ALLOW_LEGACY_BOOTSTRAP": "0",
        "POSTGRES_HOST": postgres["host"],
        "POSTGRES_PORT": str(port),
        "POSTGRES_DB": postgres["database"],
        "POSTGRES_USER": postgres["user"],
        "POSTGRES_PASSWORD": secret(postgres["password_file"]),
        "PGSSLMODE": "verify-full",
        "PGSSLROOTCERT": str(root_ca),
        "APPSEC_STORAGE_BACKEND": "s3",
        "APPSEC_S3_ENDPOINT": endpoint,
        "APPSEC_S3_BUCKET": s3["bucket"],
        "APPSEC_S3_ACCESS_KEY": secret(s3["access_key_file"], 8),
        "APPSEC_S3_SECRET_KEY": secret(s3["secret_key_file"], 16),
        "APPSEC_S3_LOCAL_HTTP": "0",
        "APPSEC_GITLAB_CONFIG": str(Path(gitlab["source_config_file"])),
        "APPSEC_GITLAB_MERGE_CONFIG": str(Path(gitlab["merge_config_file"])),
        "APPSEC_GITLAB_LOCAL_HTTP": "0",
        "APPSEC_ORCHESTRATION": "temporal",
        "APPSEC_TEMPORAL_ADDRESS": temporal,
        "APPSEC_TEMPORAL_NAMESPACE": config["temporal_namespace"],
        "APPSEC_SCANNER_PROFILE": str(profiles["semgrep"]),
        "APPSEC_GITLEAKS_PROFILE": str(profiles["gitleaks"]),
        "APPSEC_SYFT_PROFILE": str(profiles["syft"]),
        "APPSEC_GRYPE_PROFILE": str(profiles["grype"]),
    }


def probe(config):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    checks = [
        stable_https(config["public_origin"], origin=True) + "/health/ready",
    ]
    if config.get("oidc"):
        checks.append(stable_https(config["oidc"]["issuer"]) + "/.well-known/openid-configuration")
    for index, url in enumerate(checks):
        with opener.open(url, timeout=10) as response:
            data = response.read(1024 * 1024 + 1)
            if response.status != 200 or len(data) > 1024 * 1024:
                raise ValueError("HTTPS deployment probe failed")
            value = json.loads(data)
            if index == 0 and value.get("status") != "ready":
                raise ValueError("API readiness not confirmed")
            if index == 1:
                if value.get("issuer") != config["oidc"]["issuer"].rstrip("/"):
                    raise ValueError("OIDC issuer does not match discovery")
                for key in ["authorization_endpoint", "token_endpoint", "jwks_uri"]:
                    stable_https(value[key])


def caddy(config, web_root):
    site = urlsplit(stable_https(config["public_origin"], origin=True)).netloc
    return f"""# Generated deployment ingress. This file does not publish or start a server.
{site} {{
  encode gzip
  header {{
    X-Content-Type-Options nosniff
    X-Frame-Options DENY
    Referrer-Policy same-origin
    Strict-Transport-Security "max-age=31536000"
    Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    -Server
  }}
  handle /api/* {{
    reverse_proxy 127.0.0.1:8000 {{
      header_up X-Forwarded-Proto https
    }}
  }}
  handle /health/* {{
    reverse_proxy 127.0.0.1:8000 {{
      header_up X-Forwarded-Proto https
    }}
  }}
  handle {{
    root * {json.dumps(str(web_root))}
    try_files {{path}} /index.html
    file_server
  }}
}}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--write-env", type=Path)
    parser.add_argument("--caddyfile", type=Path)
    parser.add_argument("--web-root", type=Path, default=Path("/opt/appsec/apps/web/dist"))
    parser.add_argument("--probe", action="store_true")
    args = parser.parse_args()
    config = private_json(args.config)
    env = validate(config)
    from infra.ops.runtime_policy import validate_runtime
    validate_runtime(env)
    if args.probe:
        probe(config)
    if args.write_env:
        write_private(args.write_env, env)
    if args.caddyfile:
        args.caddyfile.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        args.caddyfile.write_text(caddy(config, args.web_root))
        args.caddyfile.chmod(0o600)
    print(
        "Deployment configuration validated; "
        + (
            "HTTPS/API/SSO probes passed."
            if args.probe
            else "network probes not requested; no deployment readiness claim."
        )
    )


if __name__ == "__main__":
    main()
