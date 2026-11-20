from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from apps.api.core.scan_options import exclusions
from scanners.adapters.semgrep.parser import RULES
from services.runner.runtime import build_argv


def test_semgrep_exclusions_are_individual_arguments():
    job = {
        "attempt_id": "test",
        "hard_deadline": (datetime.now(timezone.utc) + timedelta(seconds=300)).isoformat(),
        "profile": {"image": "test@sha256:" + "a" * 64, "excluded_paths": ["tests/*", "vendor/*"]},
    }
    args = build_argv(job, Path("/test/workspace"), "owner")
    assert args[-3:] == ["--exclude=tests/*", "--exclude=vendor/*", "/input"]
    assert {"--config=/rules.yaml", "--disable-nosem", "--max-target-bytes=0"} <= set(args)
    job["profile"]["semgrep_rules"] = ["appsec.python.shell"]
    args = build_argv(job, Path("/test/workspace"), "owner")
    assert "--exclude-rule=appsec.python.eval" in args
    assert "--exclude-rule=appsec.python.shell" not in args
    assert len([arg for arg in args if arg.startswith("--exclude-rule=")]) == len(RULES) - 1
    job["profile"]["excluded_paths"] = ["../secret"]
    with pytest.raises(ValueError):
        build_argv(job, Path("/test/workspace"), "owner")


def test_bounded_canonical_globs():
    assert exclusions(["tests/*", "vendor/*", "tests/*"]) == ["tests/*", "vendor/*"]
    for pattern in ["-config=evil", "~/.ssh", "\\server", "a\nb"]:
        with pytest.raises(ValueError):
            exclusions([pattern])
