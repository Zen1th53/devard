"""Opt-in real Podman timeout/crash/restart check. No simulated engine."""

import json
import os
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from services.runner.runtime import Runtime, build_argv, command, preflight  # noqa: E402

profile = json.loads(Path(os.environ["APPSEC_SCANNER_PROFILE"]).read_text())
preflight(profile)
owner = "recovery-" + uuid.uuid4().hex
attempt = str(uuid.uuid4())
name = "appsec-" + attempt
with tempfile.TemporaryDirectory() as directory:
    workspace = Path(directory)
    (workspace / "input").mkdir(mode=0o755)
    (workspace / "rules.yaml").write_text("rules: []")
    job = {
        "attempt_id": attempt,
        "hard_deadline": (datetime.now(timezone.utc) + timedelta(seconds=3)).isoformat(),
        "profile": profile,
    }
    argv = build_argv(job, workspace, owner)
    index = argv.index(profile["image"])
    argv = argv[: index + 1] + ["-c", "import time; time.sleep(120)"]
    # Child launches the runtime then dies without cleanup; conmon owns timeout.
    code = "import subprocess,sys,os; subprocess.run(sys.argv[1:],check=True,stdout=subprocess.DEVNULL); os._exit(7)"
    try:
        child = subprocess.run([sys.executable, "-c", code, "podman", *argv], timeout=30)
        assert child.returncode == 7
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            state = json.loads(command(["inspect", name]))[0]["State"]
            if not state["Running"]:
                break
            time.sleep(0.5)
        else:
            raise AssertionError("Container survived runtime hard timeout")
        started = datetime.fromisoformat(state["StartedAt"])
        finished = datetime.fromisoformat(state["FinishedAt"])
        elapsed = (finished - started).total_seconds()
        assert 1.5 <= elapsed <= 8, state
        assert not state["OOMKilled"], state
        assert state["ExitCode"] in (-1, 137), state  # conmon 2.1.10 reports -1 on runtime timeout
        runtime = Runtime(workspace / "reaper", owner)
        runtime.reap(startup=True)
        assert not json.loads(
            command(["ps", "--all", "--filter", "label=appsec.owner=" + owner, "--format=json"])
        )
    finally:
        subprocess.run(
            ["podman", "rm", "--force", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
print("Real runtime timeout/crash/reap PASS; late-finalize fencing is checked by PostgreSQL tests")
