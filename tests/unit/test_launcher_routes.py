"""Existing deployment commands stay native; VM deployment requires explicit selection."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest


@pytest.mark.parametrize(
    "args,expected",
    [
        ([], ["native"]),
        (["docker", "up"], ["full-docker", "up"]),
        (["docker", "stop"], ["full-docker", "stop"]),
        (["up", "--domain", "devard.company.test"], ["native", "--domain", "devard.company.test"]),
        (
            ["up", "--native", "--domain", "devard.company.test"],
            ["native", "--domain", "devard.company.test"],
        ),
        (["up", "--control-plane-only"], ["docker", "deploy"]),
        (
            ["appliance", "up", "--domain", "devard.company.test"],
            ["appliance", "up", "--domain", "devard.company.test"],
        ),
        (["appliance", "credentials"], ["appliance", "credentials"]),
        (["status"], ["cli", "-m", "infra.production.cli", "status"]),
        (["stop"], ["cli", "-m", "infra.production.cli", "stop"]),
        (["native", "logs"], ["cli", "-m", "infra.production.cli", "logs"]),
    ],
)
def test_launcher_dispatch_without_touching_host(tmp_path, args, expected):
    root = Path(__file__).resolve().parents[2]
    shutil.copyfile(root / "devard", tmp_path / "devard")
    for name, label in [
        ("deploy/single-host/start", "native"),
        ("deploy/containers/start", "full-docker"),
        ("deploy/docker/devard-docker", "docker"),
        ("deploy/appliance/start", "appliance"),
        ("bin/python3", "cli"),
    ]:
        script = tmp_path / name
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_text("#!/bin/sh\nprintf '%s\\n' " + label + ' "$@"\n')
        script.chmod(0o755)
    result = subprocess.run(
        ["sh", str(tmp_path / "devard"), *args],
        check=True,
        capture_output=True,
        text=True,
        env={**os.environ, "PATH": str(tmp_path / "bin") + os.pathsep + os.environ["PATH"]},
    )
    assert result.stdout.splitlines() == expected
