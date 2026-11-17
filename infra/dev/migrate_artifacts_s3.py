"""Copy and verify all existing artifact bytes before explicit S3 cutover; keep local originals."""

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
from botocore.exceptions import ClientError  # noqa: E402
from core.models import Artifact, SourceSnapshot  # noqa: E402
from core.storage import MAX_REPORT, MAX_SOURCE, S3Storage  # noqa: E402

storage = S3Storage()
try:
    storage.client.create_bucket(Bucket=storage.bucket)
except ClientError as error:
    if error.response["Error"]["Code"] not in {"BucketAlreadyExists", "BucketAlreadyOwnedByYou"}:
        raise
records = [
    (snapshot.object_key, snapshot.archive_sha256, MAX_SOURCE)
    for snapshot in SourceSnapshot.objects.all()
]
records += [
    (artifact.object_key, artifact.sha256, MAX_REPORT) for artifact in Artifact.objects.all()
]
verified = 0
for key, expected, limit in records:
    source = ROOT / ".local/artifacts" / key
    if hashlib.sha256(source.read_bytes()).hexdigest() != expected:
        raise RuntimeError("Local source hash mismatch")
    try:
        storage.put_file(key, source)
    except ClientError as error:
        if error.response["Error"]["Code"] not in {"PreconditionFailed", "412"}:
            raise
    with storage.open(key, limit) as remote:
        digest = hashlib.sha256()
        while chunk := remote.read(64 * 1024):
            digest.update(chunk)
    if digest.hexdigest() != expected:
        raise RuntimeError("S3 copied object hash mismatch")
    verified += 1
(ROOT / ".local/evidence/s3-migration.json").write_text(
    json.dumps(
        {"objects_verified": verified, "local_originals_retained": True, "bucket": storage.bucket},
        indent=2,
    )
)
print(
    f"S3 copy verified: {verified} objects; local originals retained. Backend not switched automatically."
)
