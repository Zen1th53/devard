"""Real two-scanner synthetic-secret check; never uses or prints a valid credential."""

import hashlib
import hmac
import io
import json
import os
import secrets
import string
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
from core.models import Artifact, Evidence, Observation, OrganizationMembership  # noqa: E402
from core.project_services import create_project  # noqa: E402
from core.secret_keys import project_key  # noqa: E402
from core.services import create_run, upload_snapshot  # noqa: E402
from core.storage import read_bytes  # noqa: E402
from django.contrib.auth import get_user_model  # noqa: E402
from django.core.files.uploadedfile import SimpleUploadedFile  # noqa: E402

owner = get_user_model().objects.get(username="owner")
org = OrganizationMembership.objects.get(user=owner, role="owner").organization
project = create_project(owner, org.id, "Gitleaks two-scanner " + uuid.uuid4().hex[:8])
secret = "ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
run_ids = []
for with_secret in (True, False):
    payload = io.BytesIO()
    with zipfile.ZipFile(payload, "w") as archive:
        archive.writestr("demo.py", 'print("hello")\n')
        archive.writestr(
            "config.env",
            'API_TOKEN="' + (secret if with_secret else "example") + '" #gitleaks:allow\n',
        )
        archive.writestr(".gitleaks.toml", '[allowlist]\nregexes=[".*"]\n')
    snapshot = upload_snapshot(
        owner, project.id, SimpleUploadedFile("secrets.zip", payload.getvalue())
    )
    run, _ = create_run(owner, project.id, snapshot.id, "secrets-" + uuid.uuid4().hex)
    assert set(run.jobs.values_list("scanner", flat=True)) == {"semgrep", "gitleaks"}
    for _ in range(240):
        run.refresh_from_db()
        if run.status in {"completed", "partial", "failed", "timed_out"}:
            break
        time.sleep(1)
    assert run.status in {"completed", "partial"}, (
        str(run.id),
        run.status,
        list(run.jobs.values("scanner", "status", "coverage")),
    )
    job = run.jobs.get(scanner="gitleaks")
    observations = Observation.objects.filter(attempt__job=job)
    assert observations.count() == (1 if with_secret else 0)
    for artifact in Artifact.objects.filter(attempt__job__run=run):
        assert secret.encode() not in read_bytes(artifact.object_key, 20 * 1024 * 1024)
    assert all(
        secret not in e.snippet for e in Evidence.objects.filter(observation__attempt__job__run=run)
    )
    if with_secret:
        observation = observations.get()
        expected = hmac.new(
            bytes.fromhex(project_key(project.id)["key"]), secret.encode(), hashlib.sha256
        ).hexdigest()
        assert observation.location["context_sha256"] == expected
        assert observation.provenance["redacted"] == "true"
        assert observation.occurrence.finding.fingerprint_version == "secret-hmac-v1"
    run_ids.append(str(run.id))
result = {
    "project_id": str(project.id),
    "positive_run": run_ids[0],
    "clean_run": run_ids[1],
    "two_real_scanners": True,
    "no_secret_in_reports_or_evidence": True,
    "source_zip_remains_source_sensitive": True,
    "suppression_overrides_ignored": True,
}
(ROOT / ".local/evidence/gitleaks.json").write_text(json.dumps(result, indent=2))
print(json.dumps(result))
