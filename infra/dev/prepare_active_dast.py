"""Prepare immutable Nikto/Nuclei engines in the Linux guest from official distributions."""

import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import zipfile
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[2]
VM = ROOT / ".local/vm-tools/bin/limactl"
ENV = {**os.environ, "LIMA_HOME": str(ROOT / ".local/lima")}
GUEST = [str(VM), "shell", "appsec", "--"]


def guest(*args, **kwargs):
    return subprocess.check_output([*GUEST, *args], env=ENV, **kwargs)


def fetch(url, limit=128 * 1024 * 1024):
    response = requests.get(url, timeout=(15, 300))
    response.raise_for_status()
    if len(response.content) > limit:
        raise ValueError("Download limit")
    return response.content


def prepare(scanner, template_checkout=None, enable_active=False):
    local = ROOT / ".local/active-dast" / scanner
    local.mkdir(parents=True, exist_ok=True, mode=0o700)
    engine = local / "engine"
    engine.mkdir(exist_ok=True)
    metadata = {}
    if scanner == "nikto":
        image = "ghcr.io/sullo/nikto:2.6.1"
        actual = json.loads(guest("podman", "image", "inspect", image))[0]
        source = next(
            value for value in actual["RepoDigests"] if value.startswith("ghcr.io/sullo/nikto@")
        )
        name = "appsec-nikto-export"
        guest("podman", "create", "--name", name, image)
        destination = "/tmp/appsec-nikto-vendor"
        try:
            guest("mkdir", "-p", destination)
            guest("podman", "cp", name + ":/opt/nikto/.", destination)
            guest("mkdir", "-p", destination + "/perl/XML")
            guest(
                "podman",
                "cp",
                name + ":/usr/share/perl5/vendor_perl/XML/Writer.pm",
                destination + "/perl/XML/Writer.pm",
            )
        finally:
            guest("podman", "rm", name)
        raw = guest("tar", "-C", destination, "-cf", "-", ".")
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            for member in archive.getmembers():
                if member.isfile():
                    path = Path(member.name)
                    if path.is_absolute() or ".." in path.parts:
                        raise ValueError("Unsafe engine path")
                    dest = engine / path
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(archive.extractfile(member).read())
        metadata = {
            "source": source,
            "version": "2.6.1",
            "rule_count": sum(
                1
                for line in (engine / "databases/db_tests").read_text().splitlines()
                if line.startswith(chr(34))
            ),
        }
    else:
        release = json.loads(
            fetch("https://api.github.com/repos/projectdiscovery/nuclei/releases/latest")
        )
        version = release["tag_name"].removeprefix("v")
        name = "nuclei_" + version + "_linux_arm64.zip"
        asset = next(a for a in release["assets"] if a["name"] == name)
        checkpoint = local / "verified-binary.json"
        cached = json.loads(checkpoint.read_text()) if checkpoint.exists() else {}
        if not (
            (engine / "nuclei").exists()
            and cached.get("version") == version
            and cached.get("source") == asset["browser_download_url"]
            and hashlib.sha256((engine / "nuclei").read_bytes()).hexdigest() == cached.get("sha256")
        ):
            binary = fetch(asset["browser_download_url"])
            checksum_asset = next(a for a in release["assets"] if "checksums" in a["name"])
            checksums = fetch(checksum_asset["browser_download_url"]).decode()
            if not any(
                line.split()[-1] == name and line.split()[0] == hashlib.sha256(binary).hexdigest()
                for line in checksums.splitlines()
                if len(line.split()) == 2
            ):
                raise ValueError("Nuclei checksum mismatch")
            with zipfile.ZipFile(io.BytesIO(binary)) as archive:
                (engine / "nuclei").write_bytes(archive.read("nuclei"))
                (engine / "nuclei").chmod(0o755)
                for name in ["LICENSE.md", "LICENSE"]:
                    if name in archive.namelist():
                        (engine / "LICENSE").write_bytes(archive.read(name))
            checkpoint.write_text(
                json.dumps(
                    {
                        "version": version,
                        "source": asset["browser_download_url"],
                        "sha256": hashlib.sha256((engine / "nuclei").read_bytes()).hexdigest(),
                    }
                )
            )
        release_templates = json.loads(
            fetch("https://api.github.com/repos/projectdiscovery/nuclei-templates/releases/latest")
        )
        tag = release_templates["tag_name"]
        ref = json.loads(
            fetch("https://api.github.com/repos/projectdiscovery/nuclei-templates/commits/" + tag)
        )["sha"]
        if not re.fullmatch("[a-f0-9]{40}", ref):
            raise ValueError("Template revision")
        if template_checkout:
            checkout = Path(template_checkout).resolve()
            remote = (
                subprocess.check_output(["git", "-C", str(checkout), "remote", "get-url", "origin"])
                .decode()
                .strip()
            )
            if remote != "https://github.com/projectdiscovery/nuclei-templates.git":
                raise ValueError("Official template repository required")
            if subprocess.check_output(["git", "-C", str(checkout), "status", "--porcelain"]):
                raise ValueError("Unmodified template checkout required")
            ref = (
                subprocess.check_output(["git", "-C", str(checkout), "rev-parse", "HEAD"])
                .decode()
                .strip()
            )
            payload = subprocess.check_output(
                [
                    "git",
                    "-C",
                    str(checkout),
                    "archive",
                    "--format=tar",
                    "--prefix=templates/",
                    "HEAD",
                    "http",
                    "helpers",
                    "LICENSE.md",
                ]
            )
        else:
            payload = fetch(
                "https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/" + ref
            )
        groups = {}
        with tarfile.open(fileobj=io.BytesIO(payload)) as archive:
            for member in archive.getmembers():
                path = Path(*Path(member.name).parts[1:])
                if (
                    not member.isfile()
                    or path.is_absolute()
                    or ".." in path.parts
                    or not path.parts
                    or path.parts[0] not in {"http", "helpers", "LICENSE.md", "LICENSE", "NOTICE"}
                ):
                    continue
                if member.size > 16 * 1024 * 1024:
                    raise ValueError("Template file limit")
                dest = engine / "templates" / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(archive.extractfile(member).read())
                if len(path.parts) > 2 and path.parts[0] == "http" and path.suffix == ".yaml":
                    groups[path.parts[1]] = groups.get(path.parts[1], 0) + 1
        metadata = {
            "source": asset["browser_download_url"],
            "version": version,
            "templates_revision": ref,
            "template_groups": sorted(groups),
            "group_counts": groups,
            "rule_count": sum(groups.values()),
        }
    files = {
        str(p.relative_to(engine)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(engine.rglob("*"))
        if p.is_file()
    }
    digest = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
    manifest = {"files": files, **metadata}
    (local / "manifest.json").write_text(json.dumps(manifest, indent=2))
    home = guest("sh", "-c", 'printf %s "$HOME"').decode()
    destination = home + "/.config/appsec/active-" + scanner + "-" + digest[:20]
    guest("mkdir", "-p", destination)
    subprocess.run(
        [str(VM), "copy", str(engine), "appsec:" + destination + "/"],
        env=ENV,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    subprocess.run(
        [str(VM), "copy", str(local / "manifest.json"), "appsec:" + destination + "/manifest.json"],
        env=ENV,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    profile_base = json.loads((ROOT / ".local/dast.json").read_text())
    base = next(
        b["scanners"]["zap"] for b in profile_base["networks"].values() if "zap" in b["scanners"]
    )
    rules = ROOT / f"scanners/adapters/{scanner}/active.json"
    profile = {
        "image": base["image"],
        "platform": "linux/arm64",
        "scanner_version": metadata["version"],
        "license_reviewed": True,
        "rules_sha256": hashlib.sha256(rules.read_bytes()).hexdigest(),
        "engine_path": destination,
        "engine_sha256": digest,
        "engine_source": metadata["source"],
        "timeout_seconds": 1800,
        **{
            k: metadata[k]
            for k in ["template_groups", "group_counts", "rule_count"]
            if k in metadata
        },
    }
    for b in profile_base["networks"].values():
        if enable_active:
            if b.get("isolation") != "internal-single-target" or b.get("origin") not in {
                "http://appsec-target:8080",
                "https://appsec-target:8443",
            }:
                raise ValueError(
                    "Only dedicated local fixture bindings can be enabled by this helper"
                )
            zap = b.get("scanners", {}).get("zap")
            if not zap:
                raise ValueError("Pinned ZAP profile required")
            zap["active"] = {key: value for key, value in zap.items() if key != "active"}
            zap["active"].update(
                rules_sha256=hashlib.sha256(
                    (ROOT / "scanners/adapters/zap/active.json").read_bytes()
                ).hexdigest(),
                timeout_seconds=1800,
            )
            b["allowed_modes"] = ["active", "workflow"]
        if scanner == "nuclei":
            b["scanners"].setdefault(scanner, {})["active"] = profile
        else:
            b["scanners"][scanner] = profile
    config = ROOT / ".local/dast.json"
    temp = config.with_suffix(".active.tmp")
    temp.touch(mode=0o600)
    temp.write_text(json.dumps(profile_base, indent=2) + "\n")
    temp.replace(config)
    print(
        scanner,
        metadata["version"],
        metadata.get("rule_count", "native database"),
        "pinned engine prepared",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("scanner", choices=["nikto", "nuclei"])
    parser.add_argument(
        "--template-checkout", help="Unmodified official sparse Git checkout as archive fallback"
    )
    parser.add_argument(
        "--enable-active",
        action="store_true",
        help="Enable active/workflow only for the dedicated local internal fixture",
    )
    args = parser.parse_args()
    prepare(args.scanner, args.template_checkout, args.enable_active)
