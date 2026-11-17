"""Run on approved Linux guest: prepare a public feed snapshot, outside scan jobs.

No source mount or app credentials. Requires an already verified /tmp/grype-profile.json.
"""

import hashlib
import json
import subprocess
import uuid
from pathlib import Path

profile_path = Path("/tmp/grype-profile.json")
profile = json.loads(profile_path.read_text())
cache = Path.home() / ".config/appsec" / ("grype-preparation-" + uuid.uuid4().hex)
cache.mkdir(parents=True, mode=0o777)
cache.chmod(0o777)
base = [
    "podman",
    "run",
    "--rm",
    "--http-proxy=false",
    "--read-only",
    "--user=1000:1000",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--memory=1024m",
    "--pids-limit=128",
    "--cpus=1",
    "--timeout=600",
    "--tmpfs",
    "/tmp:rw,size=256m,mode=1777",
    "--env=GRYPE_CHECK_FOR_APP_UPDATE=false",
    "--env=GRYPE_DB_CACHE_DIR=/db",
]
subprocess.run(
    [*base, "--volume", str(cache) + ":/db:rw,Z", profile["image"], "db", "update"], check=True
)
subprocess.run(["podman", "unshare", "chmod", "-R", "a+rX", str(cache)], check=True)
status = json.loads(
    subprocess.check_output(
        [
            *base,
            "--network=none",
            "--volume",
            str(cache) + ":/db:ro,Z",
            profile["image"],
            "db",
            "status",
            "-o",
            "json",
        ]
    )
)
if status["valid"] is not True:
    raise SystemExit("Prepared feed is invalid")
hash_value = hashlib.sha256()
with (cache / "6/vulnerability.db").open("rb") as source:
    while chunk := source.read(1024 * 1024):
        hash_value.update(chunk)
digest = hash_value.hexdigest()
destination = cache.with_name("grype-db-" + digest[:16])
if destination.exists():
    existing = hashlib.sha256()
    with (destination / "6/vulnerability.db").open("rb") as source:
        while chunk := source.read(1024 * 1024):
            existing.update(chunk)
    if existing.hexdigest() != digest:
        raise SystemExit("Existing snapshot checksum mismatch")
    subprocess.run(["podman", "unshare", "rm", "-rf", "--", str(cache)], check=True)
else:
    cache.rename(destination)
profile.update(
    database_sha256=digest,
    database_built_at=status["built"],
    database_schema=status["schemaVersion"],
    database_source=status["from"],
    database_path=str(destination),
)
profile_path.write_text(json.dumps(profile, indent=2))
print(
    json.dumps(
        {
            k: profile[k]
            for k in ["database_sha256", "database_built_at", "database_schema", "database_source"]
        }
    )
)
