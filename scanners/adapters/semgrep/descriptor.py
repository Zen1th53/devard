"""Adapter port; profiles are operator-verified, never supplied by API callers."""

from .languages import LANGUAGES, supported
from .parser import PARSER_VERSION, parse


def descriptor(profile):
    return {
        "id": "semgrep",
        "category": "sast",
        "version": profile["scanner_version"],
        "image": profile["image"],
        "platform": profile["platform"],
        "capabilities": ["zip", *LANGUAGES, "no-build"],
        "outputs": ["semgrep-json"],
        "parser_version": PARSER_VERSION,
        "license_requirements": ["engine-reviewed", "local-rules-MIT-Apache-2.0"],
    }


def validate(profile, manifest):
    if not profile.get("license_reviewed"):
        return {"errors": ["engine_license_unreviewed"], "warnings": []}
    return {
        "errors": [],
        "warnings": []
        if any(supported(x["path"]) for x in manifest)
        else ["source_language_unsupported"],
    }


def plan(context):
    # Execution resource policy is shared with runner and cannot be overridden by user options.
    from services.runner.runtime import build_argv

    return build_argv(context["job"], context["workspace"], context["owner"])


def collect(attempt):
    return {"exit_code": attempt["exit_code"], "outcome": attempt["outcome"]}


__all__ = ["descriptor", "validate", "plan", "collect", "parse"]
