"""Pinned local SeaweedFS binary; no system installation."""

import hashlib
import subprocess
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
destination = ROOT / ".local/storage-tools"
destination.mkdir(parents=True, exist_ok=True)
archive = destination / "seaweedfs-4.54-darwin-arm64.tar.gz"
expected = "cba792274d5881fb3453291c3af53380c513e80e37aea29a2a25d20333eff325"
if not archive.exists() or hashlib.sha256(archive.read_bytes()).hexdigest() != expected:
    subprocess.run(
        [
            "curl",
            "--fail",
            "--location",
            "--silent",
            "--show-error",
            "--continue-at",
            "-",
            "--retry",
            "3",
            "--connect-timeout",
            "20",
            "--max-time",
            "1200",
            "--output",
            str(archive),
            "https://github.com/seaweedfs/seaweedfs/releases/download/4.54/darwin_arm64.tar.gz",
        ],
        check=True,
    )
if hashlib.sha256(archive.read_bytes()).hexdigest() != expected:
    raise RuntimeError("SeaweedFS SHA256 mismatch")
with tarfile.open(archive) as content:
    content.extractall(destination, filter="data")
print("Verified SeaweedFS 4.54 ready")
