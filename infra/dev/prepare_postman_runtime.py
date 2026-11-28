"""Prepare the Linux script runtime from a wheel pinned by the repository lockfile."""

import argparse
import hashlib
import io
import json
import tomllib
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--architecture", choices=["aarch64", "x86_64"], default="aarch64")
    parser.add_argument("--destination", type=Path, default=ROOT / ".local/dast-js-linux")
    args = parser.parse_args()
    lock = tomllib.loads((ROOT / "uv.lock").read_text())
    package = next(p for p in lock["package"] if p["name"] == "quickjs-ng")
    wheel = next(
        w
        for w in package["wheels"]
        if "manylinux" in w["url"] and args.architecture in w["url"] and "-abi3-" in w["url"]
    )
    with urllib.request.urlopen(wheel["url"], timeout=60) as response:
        raw = response.read(20 * 1024 * 1024 + 1)
    if "sha256:" + hashlib.sha256(raw).hexdigest() != wheel["hash"]:
        raise SystemExit("Script runtime wheel checksum mismatch")
    names = ["_quickjs.abi3.so", "quickjs/__init__.py"]
    manifest = {"version": package["version"], "files": {}}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        for name in names:
            data = archive.read(name)
            path = args.destination / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            manifest["files"][name] = hashlib.sha256(data).hexdigest()
    (args.destination / "manifest.json").write_text(json.dumps(manifest, indent=2))
    print("Prepared hash-pinned Postman runtime for " + args.architecture)


if __name__ == "__main__":
    main()
