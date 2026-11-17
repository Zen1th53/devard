"""Run the real recovery scenario against the approved project-local Lima VM."""

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)
env = {**os.environ, "LIMA_HOME": str(ROOT / ".local/lima")}
lima = str(ROOT / ".local/vm-tools/bin/limactl")
subprocess.run([sys.executable, "infra/dev/sync_vm_source.py"], check=True)
subprocess.run(
    [sys.executable, "infra/dev/source_manifest.py", ".local/evidence/recovery-source.json"],
    check=True,
)
source = json.loads((ROOT / ".local/evidence/recovery-source.json").read_text())
run = json.loads((ROOT / ".local/evidence/recovery-run.json").read_text())
subprocess.run(
    [
        lima,
        "shell",
        "--workdir=/workspace",
        "appsec",
        "--",
        "python3",
        "tests/e2e/recovery_callback.py",
        "--run-id",
        run["run_id"],
        "--source-sha256",
        source["source_sha256"],
    ],
    check=True,
    env=env,
)
subprocess.run(
    [
        lima,
        "copy",
        "appsec:/tmp/appsec-recovery-evidence.json",
        str(ROOT / ".local/evidence/recovery.json"),
    ],
    check=True,
    env=env,
)
