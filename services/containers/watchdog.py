"""Independent deadline enforcement for Docker sibling containers."""

import json
import os
import subprocess
import time
from pathlib import Path


def sweep(now=None):
    now = time.time() if now is None else now
    ids = (
        subprocess.check_output(
            [
                "docker",
                "ps",
                "-aq",
                "--filter",
                "label=devard.expires",
                "--filter",
                "label=devard.executor=" + os.environ.get("DEVARD_EXECUTOR_SCOPE", "legacy"),
            ],
            timeout=10,
        )
        .decode()
        .split()
    )
    for identity in ids:
        result = subprocess.run(["docker", "inspect", identity], capture_output=True, timeout=10)
        if result.returncode:  # Container removed between enumeration and inspection.
            continue
        row = json.loads(result.stdout)[0]
        try:
            deadline = float(row["Config"]["Labels"]["devard.expires"])
        except (KeyError, TypeError, ValueError):
            deadline = 0
        if not now < deadline:
            subprocess.run(
                ["docker", "rm", "-f", identity], check=True, timeout=15, stdout=subprocess.DEVNULL
            )


def main():
    path = Path(os.environ["DEVARD_WATCHDOG_HEARTBEAT"])
    while True:
        sweep()
        path.touch(mode=0o644)
        time.sleep(2)


if __name__ == "__main__":
    main()
