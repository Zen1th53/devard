"""Resolve chosen Docker Hub tags into immutable digests; does not attest runtime/license."""

import hashlib
import json
import urllib.parse
import urllib.request
from pathlib import Path

images = {"postgres": ("library/postgres", "17.12"), "semgrep": ("semgrep/semgrep", "1.145.0")}
metadata = {}
for name, (repository, tag) in images.items():
    params = urllib.parse.urlencode(
        {"service": "registry.docker.io", "scope": f"repository:{repository}:pull"}
    )
    with urllib.request.urlopen("https://auth.docker.io/token?" + params, timeout=30) as response:
        token = json.load(response)["token"]
    headers = {
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json",
    }
    url = f"https://registry-1.docker.io/v2/{repository}/manifests/{tag}"
    with urllib.request.urlopen(
        urllib.request.Request(url, headers=headers), timeout=30
    ) as response:
        body = response.read()
        digest = response.headers["Docker-Content-Digest"]
    if digest != "sha256:" + hashlib.sha256(body).hexdigest():
        raise SystemExit("Registry digest mismatch")
    data = json.loads(body)
    platforms = [
        x["platform"]
        for x in data.get("manifests", [])
        if x.get("platform", {}).get("os") == "linux"
    ]
    metadata[name] = {
        "tag": tag,
        "image": f"docker.io/{repository}@{digest}",
        "platforms": platforms,
        "runtime_verified": False,
        "license_reviewed": False,
    }
output = Path(__file__).resolve().parents[2] / "infra/dev/images.json"
output.write_text(json.dumps(metadata, indent=2) + "\n")
print("Registry digests resolved; runtime/license verification still required")
