"""Real API lease + child crash + conmon timeout + startup reaper + late finalize."""

import argparse
import json
import subprocess
import sys
import tempfile
import time
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from services.runner.__main__ import API  # noqa: E402
from services.runner.runtime import Runtime, build_argv, command, preflight  # noqa: E402

parser = argparse.ArgumentParser()
parser.add_argument("--run-id", required=True)
parser.add_argument("--source-sha256", required=True)
args = parser.parse_args()
profile = json.loads(Path("/tmp/appsec-scanner-profile.json").read_text())
preflight(profile)
credentials = json.loads(Path("/tmp/appsec-runner-env.json").read_text())
api = API("http://127.0.0.1:18000", credentials["APPSEC_RUNNER_TOKEN"])
job = api.call("lease", {"runner_id": "recovery-verifier"})
leased_at = time.monotonic()
assert job is not None and job["run_id"] == args.run_id, "Unexpected queue state"
attempt_api = API("http://127.0.0.1:18000", job["capability"], job["attempt_id"])
owner = "recovery-" + job["attempt_id"]
name = "appsec-" + job["attempt_id"]
probe = """import os,json
from pathlib import Path
status=dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
print(json.dumps({'uid':os.geteuid(),'no_new_privs':status['NoNewPrivs'].strip(),'seccomp':status['Seccomp'].strip(),'cap_eff':status['CapEff'].strip(),
'memory_max':Path('/sys/fs/cgroup/memory.max').read_text().strip(),'pids_max':Path('/sys/fs/cgroup/pids.max').read_text().strip(),
'cpu_max':Path('/sys/fs/cgroup/cpu.max').read_text().strip(),'interfaces':os.listdir('/sys/class/net'),
'root_readonly':bool(os.statvfs('/').f_flag & os.ST_RDONLY),'output_capacity':os.statvfs('/output').f_blocks*os.statvfs('/output').f_frsize}))
"""
with tempfile.TemporaryDirectory() as temporary:
    runtime = Runtime(Path(temporary) / "jobs", owner)
    workspace = runtime.root / job["attempt_id"]
    workspace.mkdir(mode=0o755)
    (workspace / "input").mkdir(mode=0o755)
    (workspace / "rules.yaml").write_text("rules: []")
    # Shorter runtime deadline for the crash test; server lease remains the real 60s lease.
    job["hard_deadline"] = (datetime.now(timezone.utc) + timedelta(seconds=8)).isoformat()
    argv = build_argv(job, workspace, owner)
    image_index = argv.index(profile["image"])
    argv = argv[: image_index + 1] + ["-c", "import time; time.sleep(120)"]
    child_code = "import subprocess,sys,os;subprocess.run(sys.argv[1:],check=True,stdout=subprocess.DEVNULL);os._exit(7)"
    try:
        child = subprocess.run([sys.executable, "-c", child_code, "podman", *argv], timeout=30)
        assert child.returncode == 7
        info = json.loads(command(["inspect", name]))[0]
        assert info["State"]["Running"]
        isolation = json.loads(command(["exec", name, "python3", "-c", probe]))
        assert isolation["uid"] == 1000
        assert isolation["no_new_privs"] == "1" and isolation["seccomp"] == "2"
        assert int(isolation["cap_eff"], 16) == 0
        assert isolation["memory_max"] == str(1024 * 1024 * 1024)
        assert isolation["pids_max"] == "128"
        quota, period = map(int, isolation["cpu_max"].split())
        assert quota == period
        assert isolation["interfaces"] == ["lo"] and isolation["root_readonly"]
        assert isolation["output_capacity"] == 24 * 1024 * 1024
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            state = json.loads(command(["inspect", name]))[0]["State"]
            if not state["Running"]:
                break
            time.sleep(0.5)
        else:
            raise AssertionError("Runtime did not terminate container after runner crash")
        duration = (
            datetime.fromisoformat(state["FinishedAt"]) - datetime.fromisoformat(state["StartedAt"])
        ).total_seconds()
        assert 6 <= duration <= 12 and not state["OOMKilled"] and state["ExitCode"] in (-1, 137)
        runtime.reap(startup=True)
        assert not workspace.exists()
        assert not json.loads(
            command(["ps", "--all", "--filter", "label=appsec.owner=" + owner, "--format=json"])
        )
        while time.monotonic() - leased_at < 62:
            remaining = int(62 - (time.monotonic() - leased_at))
            print(
                f"Container stopped/reaped; waiting for real lease expiry: {remaining}s", flush=True
            )
            time.sleep(min(10, max(1, remaining)))
        try:
            attempt_api.call("finalize", {"exit_code": None, "outcome": "failed"})
            raise AssertionError("Late finalize was accepted")
        except urllib.error.HTTPError as error:
            assert error.code == 409, error.code
        evidence = {
            "source_sha256": args.source_sha256,
            "run_id": args.run_id,
            "attempt_id": job["attempt_id"],
            "runner_child_exit": child.returncode,
            "container_exit": state["ExitCode"],
            "container_duration_seconds": duration,
            "startup_reap": True,
            "workspace_removed": True,
            "late_finalize_http": 409,
            "isolation": isolation,
            "independent_verification": "not_attested",
        }
        Path("/tmp/appsec-recovery-evidence.json").write_text(json.dumps(evidence, indent=2))
    finally:
        subprocess.run(
            ["podman", "rm", "--force", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
print("Real crash/runtime timeout/restart reap/late finalize PASS", flush=True)
