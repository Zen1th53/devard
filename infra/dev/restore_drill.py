"""Restore an existing backup into a temporary, independent loopback S3 server.

Uses the existing pinned local SeaweedFS binary, dedicated ports/directories and
fresh private credentials. Never restarts or changes the live object-store service.
"""

import argparse
import json
import os
import secrets
import socket
import subprocess
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from infra.ops.backup import ROOT, restore, target_client
from infra.ops.common import write_private


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup", type=Path, required=True)
    parser.add_argument("--quarantine-activation", action="store_true")
    args = parser.parse_args()
    started_at = datetime.now(timezone.utc)
    timer = time.monotonic()
    ports = [9433, 8182, 8989, 8433]
    for port in ports:
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", port))
    folder = ROOT / ".local/restore-service" / uuid.uuid4().hex
    folder.mkdir(parents=True, mode=0o700)
    data = folder / "data"
    data.mkdir(mode=0o700)
    access = secrets.token_hex(16)
    secret = secrets.token_urlsafe(40)
    config = folder / "s3.json"
    env = folder / "target-env.json"
    write_private(
        config,
        {
            "identities": [
                {
                    "name": "isolated-restore",
                    "credentials": [{"accessKey": access, "secretKey": secret}],
                    "actions": ["Admin", "Read", "Write", "List", "Tagging"],
                }
            ]
        },
    )
    write_private(
        env,
        {
            "APPSEC_S3_ENDPOINT": "http://127.0.0.1:8433",
            "APPSEC_S3_ACCESS_KEY": access,
            "APPSEC_S3_SECRET_KEY": secret,
            "APPSEC_S3_LOCAL_HTTP": "1",
        },
    )
    command = [
        str(ROOT / ".local/storage-tools/weed"),
        "server",
        "-s3",
        "-ip=127.0.0.1",
        "-ip.bind=127.0.0.1",
        "-master.port=9433",
        "-master.telemetry=false",
        "-volume.port=8182",
        "-volume.max=16",
        "-filer.port=8989",
        "-s3.port=8433",
        "-s3.port.iceberg=0",
        "-s3.port.lance=0",
        "-filer.disableHttp",
        "-filer.exposeDirectoryData=false",
        "-dir=" + str(data),
        "-s3.config=" + str(config),
    ]
    log_path = folder / "service.log"
    fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as log:
        process = subprocess.Popen(command, cwd=data, stdout=log, stderr=subprocess.STDOUT)
        try:
            client = target_client(env)
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError("Isolated S3 server stopped")
                try:
                    client.list_buckets()
                    break
                except Exception:
                    time.sleep(0.2)
            else:
                raise RuntimeError("Isolated S3 server not ready")
            suffix = uuid.uuid4().hex[:16]
            evidence = restore(
                ROOT / ".local/dev-env.json",
                args.backup,
                ROOT / ".local/backup-tools/postgresql/bin",
                "appsec_restore_" + suffix,
                "appsec-restore-" + suffix,
                cleanup=True,
                target_s3_env=env,
                quarantine_activation=args.quarantine_activation,
            )
            manifest = json.loads((args.backup / "manifest.json").read_text())
            snapshot_at = manifest.get("database_snapshot_at")
            # Older backups record completion time only, which would understate data age.
            age = (
                (started_at - datetime.fromisoformat(snapshot_at)).total_seconds()
                if snapshot_at
                else None
            )
            elapsed = time.monotonic() - timer
            evidence["recovery_measurements"] = {
                "started_at": started_at.isoformat(),
                "database_snapshot_at": snapshot_at,
                "recovery_point_age_seconds": round(age, 2) if age is not None else None,
                "within_24h_at_drill_start": 0 <= age <= 86400 if age is not None else None,
                "restore_verify_cleanup_seconds": round(elapsed, 2),
                "within_4h_for_data_restore": elapsed <= 14400,
                "scope": "Application PostgreSQL and referenced artifacts, isolated restoration. Identity, Temporal, authority reprovisioning and traffic cutover excluded.",
            }
            write_private(ROOT / ".local/evidence/backup-restore.json", evidence)
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
    print("Independent restore service stopped; live storage service untouched")


if __name__ == "__main__":
    main()
