"""Run on the Linux runner before enabling a pinned scanner profile."""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from services.runner.runtime import command, preflight  # noqa: E402

parser = argparse.ArgumentParser()
parser.add_argument(
    "--scanner", choices=["semgrep", "gitleaks", "syft", "grype"], default="semgrep"
)
parser.add_argument("--image", required=True, help="Already-pulled image@sha256:digest")
parser.add_argument("--platform", required=True, choices=["linux/amd64", "linux/arm64"])
parser.add_argument("--output", type=Path, required=True)
parser.add_argument("--license-reviewed", action="store_true", required=True)
args = parser.parse_args()
if not re.fullmatch(r"[a-zA-Z0-9./:_-]+@sha256:[a-f0-9]{64}", args.image):
    raise SystemExit("Immutable image digest required")
profile = {
    "image": args.image,
    "platform": args.platform,
    "license_reviewed": True,
    "rules_sha256": hashlib.sha256(
        (
            ROOT
            / (
                f"scanners/adapters/{args.scanner}/config.yaml"
                if args.scanner in {"syft", "grype"}
                else (
                    "scanners/adapters/gitleaks/gitleaks.toml"
                    if args.scanner == "gitleaks"
                    else "scanners/adapters/semgrep/rules.yaml"
                )
            )
        ).read_bytes()
    ).hexdigest(),
}
preflight(profile)
version = (
    command(
        [
            "run",
            "--rm",
            "--pull=never",
            "--timeout=30",
            "--network=none",
            "--http-proxy=false",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--user=1000:1000",
            "--memory=512m",
            "--pids-limit=64",
            "--cpus=1",
            "--log-driver=none",
            "--tmpfs",
            "/tmp:rw,size=64m,mode=1777",
            "--env=HOME=/tmp",
            "--env=SEMGREP_ENABLE_VERSION_CHECK=0",
            "--env=SEMGREP_SEND_METRICS=off",
            "--workdir=/tmp",
            "--entrypoint="
            + ("/" + args.scanner if args.scanner in {"syft", "grype"} else args.scanner),
            args.image,
            *(
                ["version", "-o", "json"]
                if args.scanner in {"syft", "grype"}
                else ["version" if args.scanner == "gitleaks" else "--version"]
            ),
        ]
    )
    .decode()
    .strip()
)
if args.scanner in {"syft", "grype"}:
    version = json.loads(version)["version"]
if args.scanner == "gitleaks":
    version = version.removeprefix("v")
if not re.fullmatch(r"\d+\.\d+\.\d+", version):
    raise SystemExit("Unexpected engine version output")
profile["scanner_version"] = version
args.output.parent.mkdir(parents=True, exist_ok=True)
args.output.write_text(json.dumps(profile, indent=2) + "\n")
print("Pinned profile written; this is not E2E verification")
