"""Fingerprint current integration source; evidence alone does not imply independent PASS."""

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EXCLUDED = {
    ".git",
    ".marshal",
    ".local",
    ".venv",
    "node_modules",
    "dist",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
}
files = {}
for path in sorted(ROOT.rglob("*")):
    relative = path.relative_to(ROOT)
    if any(part in EXCLUDED for part in relative.parts) or not path.is_file() or path.is_symlink():
        continue
    files[str(relative)] = hashlib.sha256(path.read_bytes()).hexdigest()
payload = json.dumps(files, sort_keys=True, separators=(",", ":")).encode()
output = Path(sys.argv[1])
output.parent.mkdir(parents=True, exist_ok=True)
output.write_text(
    json.dumps(
        {
            "source_sha256": hashlib.sha256(payload).hexdigest(),
            "files": files,
            "independent_verification": "not_attested",
        },
        indent=2,
    )
    + "\n"
)
print("Current source manifest written; independent verification is still required")
