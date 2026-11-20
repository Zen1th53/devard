"""Operator-only configuration helpers. No credential values in diagnostics."""

import json
import os
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def private_json(path):
    path = Path(path)
    info = path.stat()
    if path.is_symlink() or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise ValueError("Private owner-only JSON file required")
    value = json.loads(path.read_text())
    if not isinstance(value, dict):
        raise ValueError("Configuration object required")
    return value


def load_env(path):
    value = private_json(path)
    if any(not isinstance(k, str) or not isinstance(v, str) for k, v in value.items()):
        raise ValueError("Environment configuration must contain strings")
    os.environ.update(value)
    return value


def write_private(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_name(path.name + ".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as output:
        json.dump(value, output, indent=2)
        output.write("\n")
    os.replace(temporary, path)
    path.chmod(0o600)
