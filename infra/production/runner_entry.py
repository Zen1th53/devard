"""Rootless scanner service launcher; accepts runner-only credentials."""

import json
import os
import sys
from pathlib import Path

from infra.ops.common import private_json


def main():
    values = private_json(Path(sys.argv[1]))
    if not values or set(values) - {"APPSEC_RUNNER_IDENTITIES_JSON"}:
        raise SystemExit("Use enrolled project identities, never control-plane credentials")
    if any(not isinstance(v, str) for v in values.values()):
        raise SystemExit("Runner credential values must be strings")
    json.loads(values["APPSEC_RUNNER_IDENTITIES_JSON"])
    os.execvpe(
        sys.executable,
        [sys.executable, "-m", "services.runner", *sys.argv[2:]],
        {**os.environ, **values},
    )


if __name__ == "__main__":
    main()
