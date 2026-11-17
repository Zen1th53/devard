"""Create a normal, authorized demo run for the real runner crash test."""

import json
import os
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)
os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
sys.path.insert(0, str(ROOT / "apps/api"))
import django  # noqa: E402

django.setup()
from core.models import Membership  # noqa: E402
from core.services import create_run, upload_snapshot  # noqa: E402
from django.contrib.auth import get_user_model  # noqa: E402
from django.core.files.uploadedfile import SimpleUploadedFile  # noqa: E402

user = get_user_model().objects.get(username="developer")
project = Membership.objects.get(user=user, project__name="Python demo").project
snapshot = upload_snapshot(
    user,
    project.id,
    SimpleUploadedFile("recovery.zip", (ROOT / ".local/vulnerable.zip").read_bytes()),
)
run, _ = create_run(user, project.id, snapshot.id, "recovery-" + uuid.uuid4().hex)
output = {"run_id": str(run.id), "snapshot_id": str(snapshot.id)}
(ROOT / ".local/evidence/recovery-run.json").write_text(json.dumps(output))
print(json.dumps(output))
