"""Download pinned local Keycloak and a verified Temurin JDK; no system installation."""

import hashlib
import json
import subprocess
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOCAL = ROOT / ".local/identity"
LOCAL.mkdir(parents=True, exist_ok=True)


def get(url):
    with urllib.request.urlopen(url, timeout=60) as response:
        return json.load(response)


def download(url, target, digest):
    if target.exists() and hashlib.sha256(target.read_bytes()).hexdigest() == digest:
        return
    print(f"Downloading/resuming {target.name}", flush=True)
    subprocess.run(
        [
            "curl",
            "--fail",
            "--location",
            "--silent",
            "--show-error",
            "--continue-at",
            "-",
            "--retry",
            "3",
            "--retry-delay",
            "2",
            "--connect-timeout",
            "20",
            "--max-time",
            "1200",
            "--output",
            str(target),
            url,
        ],
        check=True,
    )
    if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
        raise RuntimeError("Distribution checksum mismatch")


jdk = get("https://api.github.com/repos/adoptium/temurin25-binaries/releases/tags/jdk-25.0.5%2B8")
package = next(
    item
    for item in jdk["assets"]
    if item["name"] == "OpenJDK25U-jdk_aarch64_mac_hotspot_25.0.5_8.tar.gz"
)
package_sha = "36dc14d797aaff6d89aab302cd053fdba6207dfdcf772052fa7b023a94b0e857"
download(package["browser_download_url"], LOCAL / "jdk.tar.gz", package_sha)
if not (LOCAL / "jdk").exists():
    destination = LOCAL / "jdk"
    destination.mkdir()
    with tarfile.open(LOCAL / "jdk.tar.gz") as archive:
        archive.extractall(destination, filter="data")

release = get("https://api.github.com/repos/keycloak/keycloak/releases/tags/26.8.2")
asset = next(item for item in release["assets"] if item["name"] == "keycloak-26.8.2.tar.gz")
digest = asset.get("digest", "").removeprefix("sha256:")
if len(digest) != 64:
    raise RuntimeError("GitHub release does not expose a SHA256 digest")
download(asset["browser_download_url"], LOCAL / "keycloak.tar.gz", digest)
if not (LOCAL / "keycloak-26.8.2").exists():
    with tarfile.open(LOCAL / "keycloak.tar.gz") as archive:
        archive.extractall(LOCAL, filter="data")
metadata = {
    "jdk_release": jdk["tag_name"],
    "jdk_sha256": package_sha,
    "keycloak_version": "26.8.2",
    "keycloak_sha256": digest,
}
(LOCAL / "distributions.json").write_text(json.dumps(metadata, indent=2))
print("Verified local OIDC distributions ready", flush=True)
