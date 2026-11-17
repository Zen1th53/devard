"""Local-only durable Temporal dev server; not a production deployment."""

import os
from pathlib import Path

root = Path(__file__).resolve().parents[2]
base = root / ".local/temporal"
base.mkdir(parents=True, exist_ok=True)
os.execv(
    str(base / "temporal"),
    [
        str(base / "temporal"),
        "server",
        "start-dev",
        "--ip",
        "127.0.0.1",
        "--port",
        "7233",
        "--ui-port",
        "8233",
        "--db-filename",
        str(base / "history.sqlite"),
    ],
)
