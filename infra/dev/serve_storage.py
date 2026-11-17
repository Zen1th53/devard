"""Local S3-compatible service, loopback only; data remains inside the repository."""

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
data = ROOT / ".local/objectstore/data"
data.mkdir(parents=True, exist_ok=True, mode=0o700)
subprocess.run(
    [
        str(ROOT / ".local/storage-tools/weed"),
        "server",
        "-s3",
        "-ip=127.0.0.1",
        "-ip.bind=127.0.0.1",
        "-master.port=9333",
        "-master.telemetry=false",
        "-volume.port=8081",
        "-filer.port=8888",
        "-s3.port=8333",
        "-s3.port.iceberg=0",
        "-s3.port.lance=0",
        "-filer.disableHttp",
        "-filer.exposeDirectoryData=false",
        "-dir=" + str(data),
        "-s3.config=" + str(ROOT / ".local/objectstore/s3.json"),
    ],
    cwd=data,
    check=True,
)
