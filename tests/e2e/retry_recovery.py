"""Real runner pause → natural lease expiry → fenced retry → real Semgrep result.

Opt-in local test. Temporarily pauses/restarts the shared VM runner; run serially.
"""

import json
import os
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
from core.execution import finalize  # noqa: E402
from core.models import Membership, Observation  # noqa: E402
from core.services import Conflict, create_run, upload_snapshot  # noqa: E402
from django.contrib.auth import get_user_model  # noqa: E402
from django.core.files.uploadedfile import SimpleUploadedFile  # noqa: E402


def runner(*args):
    subprocess.run(
        [
            "ssh",
            "-F",
            str(ROOT / ".local/lima/appsec/ssh.config"),
            "lima-appsec",
            "systemctl",
            "--user",
            *args,
            "appsec-runner",
        ],
        check=True,
    )


def wait(check, timeout=120):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        value = check()
        if value:
            return value
        time.sleep(0.2)
    raise AssertionError("Real runner retry timeout")


user = get_user_model().objects.get(username="developer")
project = Membership.objects.get(user=user, project__name="Python demo").project
runner("stop")
try:
    snapshot = upload_snapshot(
        user,
        project.id,
        SimpleUploadedFile("retry.zip", (ROOT / ".local/vulnerable.zip").read_bytes()),
    )
    run, _ = create_run(user, project.id, snapshot.id, "retry-" + uuid.uuid4().hex)
    job = run.jobs.get(scanner="semgrep")
    assert job.max_attempts == 2
    runner("start")
    first = wait(lambda: job.attempts.filter(attempt_number=1).first())
    runner("kill", "--kill-whom=main", "--signal=STOP")

    def expired():
        first.refresh_from_db()
        job.refresh_from_db()
        return first.status == "timed_out" and job.status == "queued"

    wait(expired, timeout=100)  # Natural 60-second expiry, no DB time manipulation.
    assert first.diagnostic_code == "lease_expired"
    try:
        finalize(first.id, {"exit_code": 0, "outcome": "completed"})
        raise AssertionError("Expired generation accepted finalize")
    except Conflict:
        pass
    runner("kill", "--kill-whom=main", "--signal=CONT")
    runner("restart")  # Startup reaper removes abandoned container/workspace.

    def completed():
        run.refresh_from_db()
        return run.status in {"completed", "partial"}

    wait(completed, timeout=180)
    second = job.attempts.get(attempt_number=2)
    assert second.status == "succeeded"
    assert second.fencing_token > first.fencing_token
    assert job.attempts.count() == 2
    assert Observation.objects.filter(attempt=first).count() == 0
    assert Observation.objects.filter(attempt=second).count() == 1
    evidence = {
        "run_id": str(run.id),
        "attempts": [str(first.id), str(second.id)],
        "natural_lease_expiry": True,
        "late_finalize_409": True,
        "real_semgrep_retry": True,
        "observation_count": 1,
    }
    (ROOT / ".local/evidence/retry-recovery.json").write_text(json.dumps(evidence, indent=2))
    print(json.dumps(evidence))
finally:
    runner("kill", "--kill-whom=main", "--signal=CONT")
    runner("start")
