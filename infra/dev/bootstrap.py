"""Configure demo secrets locally and migrate an existing PostgreSQL instance."""

import json
import os
import secrets
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)
local = ROOT / ".local"
local.mkdir(exist_ok=True, mode=0o700)
config_path = local / "dev-env.json"
if not config_path.exists():
    config = {
        "APPSEC_SECRET_KEY": secrets.token_urlsafe(48),
        "APPSEC_DEMO_PASSWORD": secrets.token_urlsafe(18),
        "APPSEC_RUNNER_TOKEN": secrets.token_urlsafe(32),
    }
    descriptor = os.open(config_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as output:
        json.dump(config, output, indent=2)
config = json.loads(config_path.read_text())
env = {**os.environ, **config}
for args in (
    ("infra/dev/create_database.py",),
    ("apps/api/manage.py", "migrate"),
    ("apps/api/manage.py", "seed_demo"),
):
    subprocess.run([sys.executable, *args], check=True, env=env)
with zipfile.ZipFile(local / "vulnerable.zip", "w", zipfile.ZIP_DEFLATED) as archive:
    archive.write(ROOT / "fixtures/python/vulnerable.py", "vulnerable.py")
print("Demo ready. Local credentials: .local/dev-env.json; users: developer, viewer")
