"""Exercise the project API and both enrolled real scanners on the local ASOC prototype."""

import io
import json
import os
import sys
import time
import uuid
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main():
    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    sys.path.insert(0, str(ROOT / "apps/api"))
    import django

    django.setup()
    from core.models import Observation, ScanRun
    from django.contrib.auth import get_user_model
    from django.core.files.uploadedfile import SimpleUploadedFile
    from rest_framework.test import APIClient

    project = json.loads((ROOT / ".local/gitlab-selfhosted/state.json").read_text())["project_id"]
    client = APIClient()
    client.force_authenticate(get_user_model().objects.get(username="owner"))
    base = f"/api/v1/projects/{project}"
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr(
            "frontend/package-lock.json",
            json.dumps(
                {
                    "name": "fixture",
                    "version": "1.0.0",
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"dependencies": {"lodash": "4.17.15"}},
                        "node_modules/lodash": {"version": "4.17.15"},
                    },
                }
            ),
        )
        archive.writestr(
            "deploy/pod.yaml",
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\nspec:\n  containers:\n    - name: web\n      image: nginx:latest\n",
        )
        archive.writestr("requirements.txt", "requests==2.19.0\n")
        archive.writestr(
            "infra/main.tf",
            'resource "aws_db_instance" "demo" {\n storage_encrypted = false\n publicly_accessible = true\n}\n',
        )
        archive.writestr("Dockerfile", "FROM alpine:latest\nRUN echo example\n")
    uploaded = client.post(
        base + "/snapshots",
        {"archive": SimpleUploadedFile("source.zip", data.getvalue())},
        format="multipart",
    )
    assert uploaded.status_code == 201, uploaded.status_code
    started = client.post(
        base + "/scan-runs",
        {"snapshot_id": uploaded.data["id"], "selected_scanners": ["osv", "checkov"]},
        format="json",
        HTTP_IDEMPOTENCY_KEY=uuid.uuid4().hex,
    )
    assert started.status_code == 201, started.data
    run = ScanRun.objects.get(id=started.data["id"])
    print("Run", run.id, flush=True)
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        if run.jobs.exclude(status__in=["failed", "succeeded", "cancelled", "timed_out"]).exists():
            time.sleep(1)
            continue
        break
    jobs = list(run.jobs.values("scanner", "status", "coverage", "diagnostic_code"))
    assert len(jobs) == 2 and all(
        j["status"] == "succeeded" and j["coverage"] == "partial" for j in jobs
    ), jobs
    observations = Observation.objects.filter(attempt__job__run=run)
    counts = {}
    for scanner, paths in [
        ("osv", {"requirements.txt", "frontend/package-lock.json"}),
        ("checkov", {"Dockerfile", "infra/main.tf", "deploy/pod.yaml"}),
    ]:
        rows = observations.filter(attempt__job__scanner=scanner)
        assert {row.location["path"] for row in rows} == paths
        counts[scanner] = rows.count()
    evidence = {"run_id": str(run.id), "project_id": project, "jobs": jobs, "observations": counts}
    (ROOT / ".local/evidence/source-checks.json").write_text(json.dumps(evidence, indent=2))
    print(json.dumps(evidence))


if __name__ == "__main__":
    main()
