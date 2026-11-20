"""Measure three manual ZIP checks on the enrolled local Semgrep worker."""

import hashlib
import io
import json
import os
import sys
import time
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from infra.ops.common import load_env, write_private  # noqa: E402


def main():
    load_env(ROOT / ".local/dev-env.json")
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    sys.path.insert(0, str(ROOT / "apps/api"))
    import django

    django.setup()
    from core import execution
    from core.models import ScanRun
    from core.services import create_run, upload_snapshot
    from django.contrib.auth import get_user_model
    from django.core.files.uploadedfile import SimpleUploadedFile

    user = get_user_model().objects.get(username="owner")
    project = json.loads((ROOT / ".local/evidence/sbom.json").read_text())["project_id"]
    if ScanRun.objects.exclude(status__in=execution.TERMINAL).exists():
        raise RuntimeError("Use an idle local queue for this concurrency sample")
    source = b'def greeting(name):\n    return f"Hello {name}"\n'
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for i in range(12):
            archive.writestr(f"module_{i}.py", source)
    data = stream.getvalue()
    snapshot = upload_snapshot(user, project, SimpleUploadedFile("pilot-semgrep.zip", data))
    ids = []
    batch = uuid.uuid4().hex
    for i in range(3):
        run, _ = create_run(user, project, snapshot.id, f"pilot-burst-{batch}-{i}", ["semgrep"])
        ids.append(run.id)
    until = time.monotonic() + 240
    while ScanRun.objects.filter(id__in=ids).exclude(status__in=execution.TERMINAL).exists():
        if time.monotonic() >= until:
            raise RuntimeError(f"Local batch {batch} exceeded measurement window")
        time.sleep(0.5)
    samples = []
    for run in ScanRun.objects.filter(id__in=ids).order_by("created_at"):
        assert (
            run.status == "completed" and run.coverage == "complete" and run.profile["preliminary"]
        )
        job = run.jobs.get(scanner="semgrep")
        attempt = job.attempts.get(status="succeeded")
        assert attempt.runner_id.startswith("registered:") and attempt.attempt_number == 1
        samples.append(
            {
                "id": str(run.id),
                "created_at": run.created_at.isoformat(),
                "leased_at": attempt.created_at.isoformat(),
                "finished_at": run.finished_at.isoformat(),
                "queue_seconds": round((attempt.created_at - run.created_at).total_seconds(), 3),
                "lease_to_complete_seconds": round(
                    (run.finished_at - attempt.created_at).total_seconds(), 3
                ),
                "scanner_version": job.profile["scanner_version"],
                "image": job.profile["image"],
            }
        )
    rows = list(ScanRun.objects.filter(id__in=ids).order_by("created_at"))
    duration = (max(r.finished_at for r in rows) - rows[0].created_at).total_seconds()
    evidence = {
        "measured_at": datetime.now(timezone.utc).isoformat(),
        "fixture_py_files": 12,
        "uncompressed_source_bytes": 12 * len(source),
        "archive_bytes": len(data),
        "archive_sha256": hashlib.sha256(data).hexdigest(),
        "runs": samples,
        "batch_elapsed_seconds": round(duration, 3),
        "observed_completions_per_minute": round(180 / duration, 2),
        "scope": "One small local ZIP, three offline preliminary Semgrep jobs on existing VM; elapsed includes queue, container startup, transfer and finalization.",
    }
    write_private(ROOT / ".local/evidence/runner-burst.json", evidence)
    print(json.dumps(evidence, indent=2))


if __name__ == "__main__":
    main()
