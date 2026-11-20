"""Operator-only configuration helpers. No credential values in diagnostics."""

import json
import os
import stat
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def private_text(path):
    # Validate the descriptor we actually read. A FIFO must never block preflight.
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        info = os.fstat(source.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
            or info.st_size > 1024 * 1024
        ):
            raise ValueError("A bounded private owner-only regular file is required")
        content = source.read(1024 * 1024 + 1)
        if len(content) > 1024 * 1024:
            raise ValueError("Private file exceeds the size limit")
        return content.decode("utf-8")


def private_json(path):
    value = json.loads(private_text(path))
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
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix="." + path.name + ".")
    try:
        with os.fdopen(fd, "w") as output:
            json.dump(value, output, indent=2)
            output.write("\n")
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)
