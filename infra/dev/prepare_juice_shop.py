"""Pinned public source fixture; STORE repack preserves every member's content/metadata.

No project code, dependency installation, or build is executed.
"""

import hashlib
import json
import urllib.request
import zipfile
from pathlib import Path

COMMIT = "266448aba68cd8ba5915f526a128da4fa7bc3f9f"
EXPECTED_SHA256 = "31b8eab735f3790f1ed43eceec889eda475a5b7388fdd843fe3e801ab746e278"
ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / ".local/juice-shop"
BASE.mkdir(parents=True, exist_ok=True)
source = BASE / "source.zip"
url = f"https://codeload.github.com/juice-shop/juice-shop/zip/{COMMIT}"
if not source.exists():
    with urllib.request.urlopen(url, timeout=120) as response:
        source.write_bytes(response.read())
if hashlib.sha256(source.read_bytes()).hexdigest() != EXPECTED_SHA256:
    raise SystemExit("Pinned Juice Shop ZIP checksum mismatch")
output = BASE / "source-stored.zip"
with zipfile.ZipFile(source) as archive:
    before = {
        item.filename: hashlib.sha256(archive.read(item)).hexdigest() for item in archive.infolist()
    }
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as repacked:
        for item in archive.infolist():
            content = archive.read(item)
            repacked.writestr(item, content, compress_type=zipfile.ZIP_STORED)
with zipfile.ZipFile(output) as archive:
    after = {
        item.filename: hashlib.sha256(archive.read(item)).hexdigest() for item in archive.infolist()
    }
assert before == after
result = {
    "repository": "https://github.com/juice-shop/juice-shop",
    "commit": COMMIT,
    "download": url,
    "original_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
    "stored_sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
    "members": len(before),
    "content_hashes_preserved": True,
    "removed_members": [],
}
(BASE / "source.json").write_text(json.dumps(result, indent=2))
print(json.dumps(result))
