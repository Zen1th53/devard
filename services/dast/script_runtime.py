"""Stage an operator-prepared, hash-verified Linux JS runtime into a scan workspace."""

import hashlib
import json
import os
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def stage(workspace):
    source = Path(os.environ.get("APPSEC_DAST_JS_RUNTIME", ROOT / ".local/dast-js-linux"))
    if not source.is_dir() and "APPSEC_DAST_JS_RUNTIME" not in os.environ:
        source = Path.home() / ".local/share/appsec/dast-js-linux"
    if not source.is_dir():
        return False
    manifest = json.loads((source / "manifest.json").read_text())
    if manifest.get("version") != "0.18.0.2" or set(manifest.get("files", {})) != {
        "_quickjs.abi3.so",
        "quickjs/__init__.py",
    }:
        raise ValueError("Unrecognized Postman JavaScript runtime")
    for name, digest in manifest["files"].items():
        path = source / name
        if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError("Postman JavaScript runtime checksum mismatch")
    for name in manifest["files"]:
        destination = workspace / name
        destination.parent.mkdir(exist_ok=True)
        shutil.copyfile(source / name, destination)
    return True
