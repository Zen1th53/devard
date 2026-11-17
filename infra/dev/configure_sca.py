"""Enable Linux-verified Syft/Grype profiles and matching runner allowlist locally."""

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
bundle_path = ROOT / ".local/scanner-profile.json"
config_path = ROOT / ".local/dev-env.json"
bundle = json.loads(bundle_path.read_text())
config = json.loads(config_path.read_text())
for scanner in ("syft", "grype"):
    path = ROOT / f".local/{scanner}-profile.json"
    profile = json.loads(path.read_text())
    assert profile["license_reviewed"] is True
    assert (
        profile["rules_sha256"]
        == hashlib.sha256(
            (ROOT / f"scanners/adapters/{scanner}/config.yaml").read_bytes()
        ).hexdigest()
    )
    if scanner == "grype":
        assert profile["database_sha256"] and profile["database_path"]
    bundle.setdefault("additional_scanners", {})[scanner] = profile
    config["APPSEC_" + scanner.upper() + "_PROFILE"] = str(path)
bundle_path.write_text(json.dumps(bundle, indent=2))
config_path.write_text(json.dumps(config, indent=2))
config_path.chmod(0o600)
print("Local SCA profiles configured; restart API and runner")
