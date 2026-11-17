"""Install verified native Temporal CLI for the current macOS ARM development host."""

import hashlib
import io
import platform
import tarfile
import urllib.request
from pathlib import Path

VERSION = "1.10.1"
SHA256 = "94f7f982b26438e8abbde6000ba471b694be6a2413b31f6162f87a9f9c48c738"
if (platform.system(), platform.machine()) != ("Darwin", "arm64"):
    raise SystemExit("This pinned development distribution is macOS ARM64 only")
url = (
    f"https://github.com/temporalio/cli/releases/download/v{VERSION}/"
    f"temporal_cli_{VERSION}_darwin_arm64.tar.gz"
)
with urllib.request.urlopen(url, timeout=120) as response:
    data = response.read()
if hashlib.sha256(data).hexdigest() != SHA256:
    raise SystemExit("Temporal CLI digest mismatch")
root = Path(__file__).resolve().parents[2] / ".local/temporal"
root.mkdir(parents=True, exist_ok=True)
with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
    member = archive.getmember("temporal")
    if not member.isfile():
        raise SystemExit("Expected regular CLI binary")
    (root / "temporal").write_bytes(archive.extractfile(member).read())
(root / "temporal").chmod(0o755)
print(f"Verified Temporal CLI {VERSION} installed")
