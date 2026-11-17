"""Copy current source into a read-only VM mount, excluding host secrets/caches."""

import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGET = ROOT / ".local/vm-source"
EXCLUDE = {
    ".git",
    ".marshal",
    ".local",
    ".venv",
    "node_modules",
    "dist",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".env",
}
TARGET.mkdir(parents=True, exist_ok=True)
for path in ROOT.iterdir():
    if path.name in EXCLUDE:
        continue
    destination = TARGET / path.name
    if path.is_symlink():
        continue
    if path.is_dir():
        shutil.copytree(
            path, destination, dirs_exist_ok=True, ignore=shutil.ignore_patterns(*EXCLUDE)
        )
    else:
        shutil.copy2(path, destination)
print("VM source snapshot synchronized without local secrets or caches")
