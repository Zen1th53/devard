"""Prepare private local S3 credentials; does not switch application backend yet."""

import json
import os
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
config_path = ROOT / ".local/dev-env.json"
config = json.loads(config_path.read_text())
config.setdefault("APPSEC_S3_ACCESS_KEY", secrets.token_hex(16))
config.setdefault("APPSEC_S3_SECRET_KEY", secrets.token_urlsafe(40))
config.update(
    {
        "APPSEC_S3_ENDPOINT": "http://127.0.0.1:8333",
        "APPSEC_S3_BUCKET": "appsec-artifacts",
        "APPSEC_S3_LOCAL_HTTP": "1",
    }
)
config_path.write_text(json.dumps(config, indent=2) + "\n")
config_path.chmod(0o600)
path = ROOT / ".local/objectstore/s3.json"
path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
credentials = {
    "identities": [
        {
            "name": "appsec-server",
            "credentials": [
                {
                    "accessKey": config["APPSEC_S3_ACCESS_KEY"],
                    "secretKey": config["APPSEC_S3_SECRET_KEY"],
                }
            ],
            "actions": ["Admin", "Read", "Write", "List", "Tagging"],
        }
    ]
}
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as output:
    json.dump(credentials, output)
print("Private local S3 credentials prepared; application backend unchanged")
