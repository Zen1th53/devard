"""Verify every packaged source file without importing application dependencies."""

import argparse
import hashlib
import json
from pathlib import Path


def verify(root):
    root = Path(root).resolve()
    manifest = json.loads((root / "SOURCE_MANIFEST.json").read_text())
    release = json.loads((root / "RELEASE.json").read_text())
    if not isinstance(manifest, dict) or not manifest:
        raise ValueError("Empty or invalid source manifest")
    fingerprint = hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()
    if fingerprint != release.get("source_sha256"):
        raise ValueError("Source manifest fingerprint mismatch")
    for name, expected in manifest.items():
        relative = Path(name)
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("Unsafe manifest path")
        path = root / relative
        if any(part.is_symlink() for part in [path, *path.parents] if part != root):
            raise ValueError("Symlink in release: " + name)
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError("Missing or changed release file: " + name)
    return {"release": release["id"], "git_commit": release.get("git_commit"), "verified_files": len(manifest)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    try:
        print(json.dumps(verify(parser.parse_args().root), indent=2))
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise SystemExit("Release verification failed: " + str(error)) from None
