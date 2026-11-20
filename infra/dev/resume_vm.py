"""Resume the already-approved local VM and rootless runner; no system installation."""

import json
import os
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)
LIMA = str(ROOT / ".local/vm-tools/bin/limactl")
ENV = {**os.environ, "LIMA_HOME": str(ROOT / ".local/lima")}
if not Path(LIMA).is_file() or not (ROOT / ".local/scanner-profile.json").is_file():
    raise SystemExit(
        "Prepare the approved VM tooling and verified scanner profile first; see linux-vm.md"
    )
with urllib.request.urlopen("http://127.0.0.1:8000/health/ready", timeout=3) as response:
    if response.status != 200:
        raise SystemExit("Start the local control plane first")
subprocess.run([sys.executable, "infra/dev/sync_vm_source.py"], check=True)
subprocess.run([LIMA, "start", "--tty=false", "appsec"], env=ENV, check=True)
config = json.loads((ROOT / ".local/dev-env.json").read_text())
credentials = ROOT / ".local/runner-env.json"
fd = os.open(credentials, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as output:
    identities = ROOT / ".local/runner-identities.json"
    if identities.exists():
        if identities.stat().st_mode & 0o077:
            raise SystemExit("Runner identity file must be private")
        json.dump({"APPSEC_RUNNER_IDENTITIES_JSON": identities.read_text()}, output)
    else:
        json.dump({"APPSEC_RUNNER_TOKEN": config["APPSEC_RUNNER_TOKEN"]}, output)
credentials.chmod(0o600)
base = [LIMA, "shell", "--workdir=/workspace", "appsec", "--"]
probe = subprocess.run(
    [
        *base,
        "python3",
        "-c",
        "import urllib.request; urllib.request.urlopen('http://127.0.0.1:18000/health/ready',timeout=3).close()",
    ],
    env=ENV,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
if probe.returncode:
    subprocess.run(
        [
            "ssh",
            "-F",
            str(ROOT / ".local/lima/appsec/ssh.config"),
            "-o",
            "ExitOnForwardFailure=yes",
            "-f",
            "-N",
            "-R",
            "18000:127.0.0.1:8000",
            "lima-appsec",
        ],
        check=True,
    )
for source, destination in (
    (credentials, "/tmp/appsec-runner-env.json"),
    (ROOT / ".local/scanner-profile.json", "/tmp/appsec-scanner-profile.json"),
    (ROOT / "infra/dev/appsec-runner.service", "/tmp/appsec-runner.service"),
):
    subprocess.run([LIMA, "copy", str(source), "appsec:" + destination], env=ENV, check=True)
script = """set -e
mkdir -p "$HOME/.config/systemd/user" "$HOME/.config/appsec"
install -m 600 /tmp/appsec-runner-env.json "$HOME/.config/appsec/runner-env.json"
install -m 644 /tmp/appsec-scanner-profile.json "$HOME/.config/appsec/scanner-profile.json"
install -m 644 /tmp/appsec-runner.service "$HOME/.config/systemd/user/appsec-runner.service"
systemctl --user daemon-reload
systemctl --user enable appsec-runner.service
systemctl --user restart appsec-runner.service
systemctl --user is-active appsec-runner.service
"""
subprocess.run([*base, "bash", "-lc", script], env=ENV, check=True)
print("Linux VM, SSH tunnel and rootless runner ready")
