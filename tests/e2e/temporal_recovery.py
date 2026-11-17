"""Opt-in real local outage/replay check. Requires active Temporal and Linux runner."""

import json
import os
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)
os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
sys.path.insert(0, str(ROOT / "apps/api"))
import django  # noqa: E402

django.setup()
from core.models import Membership, Observation, OutboxEvent, ScanRun  # noqa: E402
from core.services import create_run  # noqa: E402
from django.contrib.auth import get_user_model  # noqa: E402


def wait(check, timeout=120):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        result = check()
        if result:
            return result
        time.sleep(1)
    raise AssertionError("Real Temporal recovery timeout")


def runner(action):
    subprocess.run(
        [
            "ssh",
            "-F",
            str(ROOT / ".local/lima/appsec/ssh.config"),
            "lima-appsec",
            "systemctl",
            "--user",
            action,
            "appsec-runner",
        ],
        check=True,
    )


def status(run):
    return ScanRun.objects.get(id=run.id).status


assert os.environ["APPSEC_ORCHESTRATION"] == "temporal"
user = get_user_model().objects.get(username="developer")
project = Membership.objects.get(user=user, project__name="Python demo").project
snapshot = project.sourcesnapshot_set.latest("created_at")
worker_pid = json.loads((ROOT / ".local/serve-state.json").read_text())["orchestrator_pid"]
server_pid = int(
    subprocess.check_output(
        ["pgrep", "-f", "^/Users/admin/Documents/1/.local/temporal/temporal server start-dev"],
        text=True,
    ).strip()
)
runner("stop")
try:
    run, _ = create_run(user, project.id, snapshot.id, "replay-" + uuid.uuid4().hex)
    wait(lambda: status(run) == "queued")
    wait(
        lambda: OutboxEvent.objects.filter(
            run=run, kind="run.created", delivered_at__isnull=False
        ).exists()
    )
    os.kill(worker_pid, signal.SIGSTOP)
    # Simulate acknowledgement loss: deterministic workflow ID must prevent duplication.
    OutboxEvent.objects.filter(run=run, kind="run.created").update(delivered_at=None)
    os.kill(server_pid, signal.SIGTERM)
    time.sleep(2)
    pending, _ = create_run(user, project.id, snapshot.id, "outage-" + uuid.uuid4().hex)
    assert status(pending) == "preparing"
    log = (ROOT / ".local/temporal/recovery-server.log").open("ab")
    server = subprocess.Popen(
        [sys.executable, "infra/dev/serve_temporal.py"],
        stdout=log,
        stderr=log,
        start_new_session=True,
    )
    wait(
        lambda: (
            subprocess.run(
                [
                    str(ROOT / ".local/temporal/temporal"),
                    "--address",
                    "127.0.0.1:7233",
                    "operator",
                    "cluster",
                    "health",
                ],
                capture_output=True,
            ).returncode
            == 0
        )
    )
    os.kill(worker_pid, signal.SIGCONT)
    subprocess.run([sys.executable, "infra/dev/restart_control_plane.py"], check=True)
    wait(lambda: status(pending) == "queued")
finally:
    try:
        os.kill(worker_pid, signal.SIGCONT)
    except ProcessLookupError:
        pass
    runner("start")

for current in (run, pending):
    wait(lambda: status(current) in {"completed", "partial"}, timeout=180)
    assert current.jobs.count() >= 1
    assert all(
        job.attempts.count() == (0 if job.status == "skipped" else 1) for job in current.jobs.all()
    )
    assert Observation.objects.filter(attempt__job__run=current).count() == 1

    def workflow_done():
        try:
            response = subprocess.run(
                [
                    str(ROOT / ".local/temporal/temporal"),
                    "--address",
                    "127.0.0.1:7233",
                    "workflow",
                    "describe",
                    "--workflow-id",
                    f"scan-{current.id}",
                    "--output",
                    "json",
                ],
                capture_output=True,
                timeout=15,
            )
        except subprocess.TimeoutExpired:
            return False
        if response.returncode:
            return False
        value = json.loads(response.stdout)
        return value["workflowExecutionInfo"]["status"] == "WORKFLOW_EXECUTION_STATUS_COMPLETED"

    wait(workflow_done)

result = {
    "run_ids": [str(run.id), str(pending.id)],
    "worker_restarted": True,
    "server_restarted": True,
    "persisted_history": True,
    "outbox_redelivery": True,
    "one_generation_per_executed_job": True,
    "job_attempt_counts": {
        str(current.id): {job.scanner: job.attempts.count() for job in current.jobs.all()}
        for current in (run, pending)
    },
    "observation_counts": {
        str(current.id): Observation.objects.filter(attempt__job__run=current).count()
        for current in (run, pending)
    },
}
(ROOT / ".local/evidence/temporal-recovery.json").write_text(json.dumps(result, indent=2))
print(json.dumps(result))
