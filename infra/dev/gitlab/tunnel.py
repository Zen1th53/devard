"""Forward GitLab Runner's loopback API port to the existing host-only AppSec API."""

import subprocess
from pathlib import Path

ssh = Path.home() / ".colima/_lima/colima-appsec-gitlab/ssh.config"
if not ssh.exists():
    raise SystemExit("Start the appsec-gitlab Colima profile first")
# Probe first so repeated starts do not create duplicate forwards.
probe = subprocess.run(
    [
        "colima",
        "-p",
        "appsec-gitlab",
        "ssh",
        "--",
        "curl",
        "--silent",
        "--fail",
        "--max-time",
        "3",
        "http://127.0.0.1:18000/health/ready",
    ],
    cwd="/tmp",
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
if probe.returncode:
    hosts = [
        line.split()[1]
        for line in ssh.read_text().splitlines()
        if line.lower().startswith("host ") and "*" not in line
    ]
    if len(hosts) != 1:
        raise SystemExit("Unexpected Colima SSH host configuration")
    subprocess.run(
        [
            "ssh",
            "-F",
            str(ssh),
            "-o",
            "ExitOnForwardFailure=yes",
            "-f",
            "-N",
            "-R",
            "127.0.0.1:18000:127.0.0.1:8000",
            hosts[0],
        ],
        check=True,
    )
print("GitLab Runner API tunnel ready on guest loopback port 18000")
