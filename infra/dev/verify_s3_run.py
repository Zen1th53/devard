"""Verify the current browser scan persisted in S3 with matching DB provenance."""

import hashlib
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)
os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
sys.path.insert(0, str(ROOT / "apps/api"))
import django  # noqa: E402

django.setup()
from core.models import Artifact, ScanRun  # noqa: E402
from core.storage import MAX_REPORT, MAX_SOURCE, S3Storage  # noqa: E402

run_id = json.loads((ROOT / ".local/evidence/run.json").read_text())["id"]
run = ScanRun.objects.get(id=run_id)
artifacts = list(Artifact.objects.filter(attempt__job__run=run).select_related("attempt"))
assert {a.attempt.job_id for a in artifacts if a.attempt.status == "succeeded"} == set(
    run.jobs.exclude(status="skipped").values_list("id", flat=True)
)
assert run.status in {"completed", "partial"}
backend = S3Storage()
for key, expected, limit in [
    (run.snapshot.object_key, run.snapshot.archive_sha256, MAX_SOURCE),
    *[(artifact.object_key, artifact.sha256, MAX_REPORT) for artifact in artifacts],
]:
    assert not (ROOT / ".local/artifacts" / key).exists(), (
        "New run unexpectedly used local fallback"
    )
    with backend.open(key, limit) as source:
        digest = hashlib.sha256()
        while chunk := source.read(64 * 1024):
            digest.update(chunk)
    assert digest.hexdigest() == expected
(ROOT / ".local/evidence/s3-run.json").write_text(
    json.dumps(
        {
            "run_id": str(run.id),
            "snapshot_id": str(run.snapshot_id),
            "artifact_ids": [str(artifact.id) for artifact in artifacts],
            "s3_hashes_match": True,
            "no_local_fallback": True,
            "bucket": backend.bucket,
        },
        indent=2,
    )
)
print("Real scan snapshot/report in S3 with DB-matching SHA256; no local fallback PASS")
