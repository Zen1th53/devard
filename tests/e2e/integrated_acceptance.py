"""Independent negative/API-contract acceptance bound to the current source bytes.

No H1/production/full-MVP claim: this verifies the dedicated acceptance tests on an
isolated PostgreSQL database and refuses a moving implementation during the run.
"""

import hashlib
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from infra.ops.common import write_private  # noqa: E402


def source():
    paths = []
    # Bind the focused acceptance to the whole implementation under review, not
    # just the files exercised by these tests. This does not expand test claims.
    trees = {
        "apps/api": {".py"},
        "apps/web": {".ts", ".tsx", ".css", ".json"},
        "integrations": {".py", ".yaml", ".yml", ".toml", ".json"},
        "services": {".py", ".yaml", ".yml", ".toml", ".json"},
        "scanners/adapters": {".py", ".yaml", ".yml", ".toml", ".json"},
        "packages/contracts": {".py", ".ts", ".json"},
        "infra": {".py", ".yaml", ".yml", ".toml"},
    }
    for folder, suffixes in trees.items():
        paths.extend(
            path
            for path in (ROOT / folder).rglob("*")
            if path.is_file()
            and path.suffix in suffixes
            and not {"node_modules", "dist", "__pycache__"}.intersection(path.parts)
        )
    paths.extend(
        ROOT / p
        for p in [
            "tests/e2e/integrated_acceptance.py",
            "tests/integration/test_integrated_boundaries.py",
            "tests/unit/test_zap_proxy_boundary.py",
            "tests/unit/test_dast_rate_window.py",
            "pyproject.toml",
            "uv.lock",
            "RUNTIME-VERSION.yaml",
            "pnpm-lock.yaml",
        ]
    )
    return {
        str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(set(paths))
    }


def main():
    before = source()
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    dirty = bool(
        subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).strip()
    )
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "tests/integration/test_integrated_boundaries.py",
            "tests/unit/test_zap_proxy_boundary.py",
            "tests/unit/test_dast_rate_window.py",
            "-q",
            "--color=no",
        ],
        cwd=ROOT,
        env={**os.environ, "POSTGRES_DB": "appsec_acceptance"},
        capture_output=True,
        text=True,
    )
    after = source()
    matches = re.findall(r"(\d+) passed", result.stdout)
    evidence = {
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "git_head": head,
        "working_tree_dirty": dirty,
        "source_sha256": after,
        "source_stable": before == after,
        "pytest_exit_code": result.returncode,
        "passed_tests": int(matches[-1]) if matches else 0,
        "scope": "independent negative API/concurrency/contract and DAST runtime-boundary unit checks; not full MVP acceptance",
    }
    write_private(ROOT / ".local/evidence/independent-acceptance.json", evidence)
    if result.returncode or before != after:
        print(result.stdout)
        print(
            "Independent acceptance failed or source changed during checks; safe evidence recorded."
        )
        raise SystemExit(1)
    print(
        f"Independent current-source acceptance passed: {evidence['passed_tests']} checks, {len(after)} stable implementation/contract files; private source hashes recorded."
    )


if __name__ == "__main__":
    main()
