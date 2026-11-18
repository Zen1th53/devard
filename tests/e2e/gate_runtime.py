"""Two actual four-scanner ZIP runs: vulnerable dependency fails, clean package passes."""

import io
import json
import os
import sys
import time
import uuid
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)
os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
sys.path.insert(0, str(ROOT / "apps/api"))
import django  # noqa: E402

django.setup()
from core.gates import evaluate, verdict  # noqa: E402
from core.models import OrganizationMembership  # noqa: E402
from core.project_services import create_project  # noqa: E402
from core.services import create_run, upload_snapshot  # noqa: E402
from django.contrib.auth import get_user_model  # noqa: E402
from django.core.files.uploadedfile import SimpleUploadedFile  # noqa: E402

owner = get_user_model().objects.get(username="owner")
org = OrganizationMembership.objects.get(user=owner, role="owner").organization
results = {}
for case in ["vulnerable", "clean"]:
    project = create_project(owner, org.id, "Gate " + case + " " + uuid.uuid4().hex[:8])
    package = {"name": "appsec-gate-local-fixture", "version": "1.0.0"}
    packages = {"": package.copy()}
    if case == "vulnerable":
        package["dependencies"] = {"lodash": "4.17.20"}
        packages[""] = package.copy()
        packages["node_modules/lodash"] = {
            "version": "4.17.20",
            "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
            "license": "MIT",
        }
    lock = {"name": package["name"], "version": "1.0.0", "lockfileVersion": 3, "packages": packages}
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr("package.json", json.dumps(package))
        archive.writestr("package-lock.json", json.dumps(lock))
        archive.writestr("demo.py", 'print("gate fixture")\n')
    snapshot = upload_snapshot(owner, project.id, SimpleUploadedFile("gate.zip", stream.getvalue()))
    run, _ = create_run(owner, project.id, snapshot.id, "gate-" + uuid.uuid4().hex)
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        run.refresh_from_db()
        if run.status in {"completed", "partial", "failed", "cancelled", "timed_out"}:
            break
        time.sleep(1)
    assert run.status == "completed", (
        case,
        str(run.id),
        run.status,
        list(run.jobs.values("scanner", "status", "coverage")),
    )
    gate = evaluate(owner, run.id)
    expected = "fail" if case == "vulnerable" else "pass"
    assert gate.status == expected, (case, gate.status, gate.reasons)
    assert verdict(gate.inputs, gate.policy.document)[:2] == (gate.status, gate.reasons)
    results[case] = {
        "project_id": str(project.id),
        "run_id": str(run.id),
        "gate_id": str(gate.id),
        "archive_sha256": snapshot.archive_sha256,
        "status": gate.status,
        "reasons": len(gate.reasons),
    }
    print(case + ": " + expected, flush=True)
(ROOT / ".local/evidence/gate.json").write_text(json.dumps(results, indent=2))
print(json.dumps(results))
