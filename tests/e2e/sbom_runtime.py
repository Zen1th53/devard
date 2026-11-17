"""Real Syft CycloneDX inventory from a pinned-version dependency manifest."""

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
from core.models import SBOM, Observation, OrganizationMembership  # noqa: E402
from core.project_services import create_project  # noqa: E402
from core.services import create_run, upload_snapshot  # noqa: E402
from django.contrib.auth import get_user_model  # noqa: E402
from django.core.files.uploadedfile import SimpleUploadedFile  # noqa: E402

owner = get_user_model().objects.get(username="owner")
org = OrganizationMembership.objects.get(user=owner, role="owner").organization
project = create_project(owner, org.id, "Dependency inventory " + uuid.uuid4().hex[:8])
package = {"name": "inventory-fixture", "version": "1.0.0", "dependencies": {"lodash": "4.17.20"}}
lock = {
    "name": "inventory-fixture",
    "version": "1.0.0",
    "lockfileVersion": 3,
    "packages": {
        "": package,
        "node_modules/lodash": {
            "version": "4.17.20",
            "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
            "license": "MIT",
        },
    },
}
stream = io.BytesIO()
with zipfile.ZipFile(stream, "w") as archive:
    archive.writestr("package.json", json.dumps(package))
    archive.writestr("package-lock.json", json.dumps(lock))
    archive.writestr("demo.py", 'print("inventory test")\n')
snapshot = upload_snapshot(
    owner, project.id, SimpleUploadedFile("inventory.zip", stream.getvalue())
)
run, _ = create_run(owner, project.id, snapshot.id, "inventory-" + uuid.uuid4().hex)
for _ in range(240):
    run.refresh_from_db()
    if run.status in {"completed", "partial", "failed", "timed_out"}:
        break
    time.sleep(1)
assert run.status == "completed", (
    str(run.id),
    run.status,
    list(run.jobs.values("scanner", "status", "coverage")),
)
sbom = SBOM.objects.get(job__run=run)
lodash = sbom.components.get(name="lodash")
assert lodash.version == "4.17.20"
assert lodash.purl == "pkg:npm/lodash@4.17.20"
assert lodash.licenses == ["MIT"]
assert sbom.provenance["archive_sha256"] == snapshot.archive_sha256
sca_job = run.jobs.get(scanner="grype")
assert sca_job.depends_on_id == sbom.job_id
assert sca_job.input_artifact_id == sbom.artifact_id
sca_observations = list(Observation.objects.filter(attempt__job=sca_job))
assert sca_observations
assert any("CVE-2021-23337" in o.location["aliases"] for o in sca_observations)
for observation in sca_observations:
    assert observation.location["package_name"] == "lodash"
    assert observation.location["start_line"] is None
    assert observation.provenance["sbom_artifact_sha256"] == sbom.artifact.sha256
    assert observation.provenance["database_sha256"] == sca_job.profile["database_sha256"]
    assert observation.occurrence.finding.fingerprint_version == "sca-component-v1"

result = {
    "project_id": str(project.id),
    "run_id": str(run.id),
    "sbom_id": str(sbom.id),
    "components": sbom.component_count,
    "cyclonedx": sbom.spec_version,
    "coverage": sbom.coverage,
    "vulnerabilities": len(sca_observations),
    "database_sha256": sca_job.profile["database_sha256"],
    "artifact_id": str(sbom.artifact_id),
}
(ROOT / ".local/evidence/sbom.json").write_text(json.dumps(result, indent=2))
print(json.dumps(result))
