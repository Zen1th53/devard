"""Pure validation and compilation of approved API login recipes."""

import re

try:
    from workflow import NAME, VARIABLE, bounded, compile_workflow, header_name
except ImportError:
    from services.dast.workflow import NAME, VARIABLE, bounded, compile_workflow, header_name


def compile_auth_recipe(recipe):
    steps = recipe.get("steps", [])
    paths = {}
    for step in steps:
        if (
            not isinstance(step, dict)
            or not isinstance(step.get("path"), str)
            or not isinstance(step.get("method"), str)
        ):
            raise ValueError("Invalid authentication step")
        route = VARIABLE.sub(lambda m: "{" + m[1] + "}", step["path"])
        paths.setdefault(route, {})[step["method"].lower()] = {}
    return compile_workflow(
        {
            "paths": paths,
            "x-asoc-workflow": {
                "version": 1,
                "variables": recipe.get("variables", {}),
                "steps": steps,
            },
        },
        external_variables=recipe.get("secrets", {}),
    )


def validate_auth_recipe(recipe):
    if (
        not isinstance(recipe, dict)
        or set(recipe)
        - {
            "version",
            "variables",
            "steps",
            "secrets",
            "result",
            "verify",
            "session_ttl_seconds",
            "max_refreshes",
        }
        or recipe.get("version") != 1
    ):
        raise ValueError("Expected API authentication recipe version 1")
    steps = recipe.get("steps")
    if not isinstance(steps, list) or not 1 <= len(steps) <= 20:
        raise ValueError("Authentication requires 1–20 steps")
    if any(
        not isinstance(s, dict) or s.get("always") or s.get("on_failure", "stop") != "stop"
        for s in steps
    ):
        raise ValueError("Authentication steps must stop on failure")
    ops = compile_auth_recipe(recipe)
    secrets = recipe.get("secrets", {})
    if (
        not isinstance(secrets, dict)
        or len(secrets) > 20
        or any(
            not isinstance(k, str)
            or not NAME.fullmatch(k)
            or not isinstance(v, str)
            or v not in {"value", "username"}
            for k, v in secrets.items()
        )
    ):
        raise ValueError("Authentication secret bindings must reference value or username")
    if set(secrets) & set(recipe.get("variables", {})):
        raise ValueError("Secret bindings cannot overlap initial variables")
    extracted = {key for op in ops for key in op["workflow"].get("extract", {})}
    if extracted & set(secrets):
        raise ValueError("Response values cannot replace bound credential variables")
    result = recipe.get("result")
    if (
        not isinstance(result, dict)
        or set(result) - {"type", "variable", "cookie_name"}
        or not isinstance(result.get("type"), str)
        or result.get("type") not in {"bearer", "cookie"}
        or not isinstance(result.get("variable"), str)
        or result.get("variable") not in extracted
    ):
        raise ValueError(
            "Authentication result must name a response-extracted bearer token or cookie"
        )
    if result["type"] == "cookie":
        if not header_name(result.get("cookie_name")):
            raise ValueError("Valid authentication cookie name required")
    elif "cookie_name" in result:
        raise ValueError("Bearer result cannot specify a cookie name")
    verify = recipe.get("verify")
    if (
        not isinstance(verify, dict)
        or set(verify) != {"path", "identity_field", "expected"}
        or not isinstance(verify["path"], str)
        or not re.fullmatch(r"/[A-Za-z0-9/_-]{1,150}", verify["path"])
        or not isinstance(verify["identity_field"], str)
        or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,39}", verify["identity_field"])
        or not isinstance(verify["expected"], str)
        or not 1 <= len(verify["expected"]) <= 100
    ):
        raise ValueError(
            "Authentication requires a concrete identity verification endpoint and value"
        )
    if (
        type(recipe.get("session_ttl_seconds", 300)) is not int
        or not 10 <= recipe.get("session_ttl_seconds", 300) <= 3600
    ):
        raise ValueError("Authentication session TTL must be 10–3600 seconds")
    if (
        type(recipe.get("max_refreshes", 3)) is not int
        or not 0 <= recipe.get("max_refreshes", 3) <= 10
    ):
        raise ValueError("Authentication refresh budget must be 0–10")
    bounded(recipe, 256 * 1024)
    return recipe


def validate_runtime_profile(profile):
    if not isinstance(profile, dict) or profile.get("type") != "workflow":
        raise ValueError("Invalid API authentication profile")
    recipe = validate_auth_recipe(profile.get("recipe"))
    values = profile.get("secret_variables")
    if (
        not isinstance(values, dict)
        or set(values) != set(recipe.get("secrets", {}))
        or any(
            not isinstance(v, str) or not 1 <= len(v) <= 4096 or "\x00" in v
            for v in values.values()
        )
    ):
        raise ValueError("Invalid bound authentication credentials")
    verify = recipe["verify"]
    if any(
        profile.get(key) != verify[source]
        for key, source in [
            ("verify_path", "path"),
            ("identity_field", "identity_field"),
            ("expected", "expected"),
        ]
    ):
        raise ValueError("Authentication verification profile mismatch")
    return recipe


class AuthWorkflowFailure(ValueError):
    """Fixed public code and sanitized evidence; no request/response values."""

    def __init__(self, code, health):
        if code not in {
            "auth_workflow_failed",
            "auth_identity_mismatch",
            "auth_token_missing",
            "auth_refresh_exhausted",
        }:
            raise ValueError("Invalid authentication diagnostic")
        self.code = code
        self.health = health
        super().__init__(code)
