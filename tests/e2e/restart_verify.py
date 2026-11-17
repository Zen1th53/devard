"""After real UI E2E, restart control plane via explicit command and reread finding."""

import http.cookiejar
import json
import os
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
config = json.loads((ROOT / ".local/dev-env.json").read_text())
if config.get("APPSEC_AUTH_MODE") == "oidc":
    node_bin = ROOT / ".local/node-v22.23.3-darwin-arm64/bin"
    pnpm_bin = ROOT / ".local/frontend-tools/node_modules/.bin"
    env = {
        **os.environ,
        "APPSEC_POST_RESTART_ONLY": "1",
        "PLAYWRIGHT_BROWSERS_PATH": str(ROOT / ".local/browsers"),
        "PATH": os.pathsep.join([str(node_bin), str(pnpm_bin), os.environ["PATH"]]),
    }
    subprocess.run(
        ["pnpm", "--filter", "@appsec/web", "exec", "playwright", "test", "zz-persistence.spec.ts"],
        cwd=ROOT,
        env=env,
        check=True,
    )
    sys.exit(0)
restart = os.environ.get("APPSEC_CONTROL_PLANE_RESTART")
if not restart:
    raise SystemExit(
        "INCOMPLETE: set APPSEC_CONTROL_PLANE_RESTART to the integration supervisor restart command"
    )
# Operator-supplied trusted argv; never API/user input, never shell interpolation.
state_path = ROOT / ".local/serve-state.json"
before = json.loads(state_path.read_text())
subprocess.run(shlex.split(restart), check=True, timeout=60)
after = json.loads(state_path.read_text())
assert before["api_pid"] != after["api_pid"]
assert before["orchestrator_pid"] != after["orchestrator_pid"]
secrets = json.loads((ROOT / ".local/dev-env.json").read_text())
finding = (ROOT / ".local/evidence/finding-url.txt").read_text().strip().rsplit("/", 1)[-1]
base = os.environ.get("APPSEC_E2E_API", "http://127.0.0.1:8000")
jar = http.cookiejar.CookieJar()
client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
for _ in range(30):
    try:
        with client.open(base + "/api/v1/session", timeout=2) as response:
            session = json.load(response)
        break
    except (urllib.error.URLError, TimeoutError):
        time.sleep(1)
else:
    raise SystemExit("Control plane did not restart")
request = urllib.request.Request(
    base + "/api/v1/session/login",
    data=json.dumps(
        {"username": "developer", "password": secrets["APPSEC_DEMO_PASSWORD"]}
    ).encode(),
    headers={"Content-Type": "application/json", "X-CSRFToken": session["csrf_token"]},
)
with client.open(request) as response:
    assert json.load(response)["authenticated"] is True
with client.open(base + "/api/v1/findings/" + finding) as response:
    data = json.load(response)
expected_run = json.loads((ROOT / ".local/evidence/run.json").read_text())["id"]
assert any(
    occurrence["provenance"]["run_id"] == expected_run
    and "eval(user_input)" in occurrence.get("snippet", "")
    for occurrence in data["occurrences"]
)
manifest = json.loads((ROOT / ".local/evidence/h1-source-before.json").read_text())
(ROOT / ".local/evidence/restart.json").write_text(
    json.dumps(
        {
            "finding_id": finding,
            "run_id": expected_run,
            "source_sha256": manifest["source_sha256"],
            "before": before,
            "after": after,
            "durable_after_control_plane_restart": True,
            "independent_verification": "not_attested",
        },
        indent=2,
    )
)

print(
    "Durable finding after control-plane restart PASS; independent source-bound review still required"
)
