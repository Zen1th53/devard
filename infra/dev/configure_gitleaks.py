"""Enable an already Linux-verified profile and matching runner bundle locally."""

import hashlib
import json
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
path = ROOT / ".local/gitleaks-profile.json"
profile = json.loads(path.read_text())
rules = ROOT / "scanners/adapters/gitleaks/gitleaks.toml"
assert profile["rules_sha256"] == hashlib.sha256(rules.read_bytes()).hexdigest()
assert profile["license_reviewed"] is True
bundle_path = ROOT / ".local/scanner-profile.json"
bundle = json.loads(bundle_path.read_text())
bundle["additional_scanners"] = {"gitleaks": profile}
bundle_path.write_text(json.dumps(bundle, indent=2))
config_path = ROOT / ".local/dev-env.json"
config = json.loads(config_path.read_text())
config["APPSEC_GITLEAKS_PROFILE"] = str(path)
config.setdefault("APPSEC_SECRETS_HMAC_KEY", secrets.token_hex(32))
config_path.write_text(json.dumps(config, indent=2))
config_path.chmod(0o600)
print("Local Gitleaks profile and project fingerprint key configured; restart API and runner")
