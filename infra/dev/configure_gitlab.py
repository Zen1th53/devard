"""Provision a project-bound GitLab credential without tokens in arguments or output."""

import argparse
import getpass
import json
import os
import re
import tempfile
import uuid
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
p = argparse.ArgumentParser(description=__doc__)
p.add_argument("--instance", required=True)
p.add_argument("--url", required=True)
p.add_argument("--project", required=True, type=uuid.UUID, help="Platform project UUID")
p.add_argument("--remote-project", required=True, type=int, help="Numeric GitLab project ID")
p.add_argument("--secret-ref", required=True)
p.add_argument("--allowed-ref", action="append", required=True)
p.add_argument("--token-file", type=Path, help="Private 0600 file; otherwise use hidden prompt")
p.add_argument("--config", type=Path, default=ROOT / ".local/gitlab.json")
p.add_argument("--replace", action="store_true")
a = p.parse_args()
url = a.url.rstrip("/")
u = urlsplit(url)
if (
    u.scheme != "https"
    or not u.hostname
    or u.username
    or u.password
    or u.path
    or u.query
    or u.fragment
):
    p.error("HTTPS origin required, without path, credentials or query")
if (
    a.remote_project < 1
    or not all(re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", v) for v in [a.instance, a.secret_ref])
    or not 1 <= len(a.allowed_ref) <= 20
):
    p.error("Invalid binding identifier or ref count")
if a.token_file:
    if a.token_file.stat().st_mode & 0o077 or a.token_file.stat().st_size > 4096:
        p.error("Token file must be private (0600), at most 4096 bytes")
    token = a.token_file.read_text().strip()
else:
    token = getpass.getpass("GitLab project access token (read_api + read_repository): ")
if not 8 <= len(token) <= 4096 or any(c.isspace() for c in token):
    p.error("Invalid token")
if a.config.exists() and a.config.stat().st_mode & 0o077:
    p.error("Existing config is not private (0600)")
data = (
    json.loads(a.config.read_text()) if a.config.exists() else {"instances": {}, "credentials": {}}
)
if a.instance in data["instances"] and data["instances"][a.instance]["url"] != url:
    p.error("Instance URL already bound; use a new instance identifier")
if a.secret_ref in data["credentials"] and not a.replace:
    p.error("Credential ref already exists; --replace required")
data["instances"][a.instance] = {"url": url}
data["credentials"][a.secret_ref] = {
    "platform_project_id": str(a.project),
    "instance_id": a.instance,
    "project_id": a.remote_project,
    "allowed_refs": a.allowed_ref,
    "token": token,
}
a.config.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
fd, name = tempfile.mkstemp(dir=a.config.parent, prefix=".gitlab-")
try:
    with os.fdopen(fd, "w") as output:
        os.fchmod(output.fileno(), 0o600)
        json.dump(data, output, indent=2)
    os.replace(name, a.config)
finally:
    Path(name).unlink(missing_ok=True)
print(
    "GitLab binding saved. Select the approved credential in the project UI and verify connection."
)
