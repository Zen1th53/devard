"""Load only runner identity from a guest-local 0600 file; never expose it in argv."""

import json
import os
import stat
import sys
from pathlib import Path

credentials = Path(sys.argv[1])
if stat.S_IMODE(credentials.stat().st_mode) != 0o600:
    raise SystemExit("Runner credentials must have mode 0600")
values = json.loads(credentials.read_text())
if not values or set(values) - {"APPSEC_RUNNER_TOKEN", "APPSEC_RUNNER_IDENTITIES_JSON"}:
    raise SystemExit("Expected runner-only credential file")
os.chdir(Path(__file__).resolve().parents[2])
os.execvpe(
    sys.executable,
    [sys.executable, "-m", "services.runner", *sys.argv[2:]],
    {**os.environ, **values},
)
