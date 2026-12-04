"""Prepare a dedicated Linux host; no application data or security policy changes."""

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path


def package_plan(release, arch):
    if arch not in {"x86_64", "aarch64"}:
        raise ValueError("Supported architectures: x86_64 and aarch64")
    distro, version = release.get("ID"), release.get("VERSION_ID")
    common = [
        "podman",
        "slirp4netns",
        "fuse-overlayfs",
        "netavark",
        "aardvark-dns",
        "ca-certificates",
        "curl",
        "openssl",
    ]
    if (distro, version) in {("ubuntu", "24.04"), ("debian", "13")}:
        packages = ["python3", "python3-venv", "uidmap", "dbus-user-session", "util-linux", *common]
        if arch == "aarch64":
            packages += ["qemu-user-static", "binfmt-support"]
        return "apt", "python3", packages
    raise ValueError(
        "Full installation supports Ubuntu 24.04 and Debian 13 (systemd, amd64/arm64). Other distributions need a supported VM or the control-plane-only deployment."
    )


def run(*args):
    subprocess.run(args, check=True)


def prepare():
    if platform.system() != "Linux" or os.geteuid() != 0:
        raise ValueError("Run this installer as root on the target Linux server")
    _, python, packages = package_plan(platform.freedesktop_os_release(), platform.machine())
    if not Path("/run/systemd/system").is_dir():
        raise ValueError(
            "A booted systemd host is required; a normal Docker container is not a host"
        )
    if not Path("/sys/fs/cgroup/cgroup.controllers").exists():
        raise ValueError("Enable cgroup v2 and reboot before installing rootless workers")
    if (
        shutil.which("getenforce")
        and subprocess.check_output(["getenforce"], text=True).strip() == "Enforcing"
    ):
        raise ValueError(
            "SELinux enforcing is not yet supported by the starter bind mounts. Use an Ubuntu/Debian VM; the installer will not disable SELinux."
        )
    if os.environ.get("DEVARD_DOCKER_SOCKET", "/var/run/docker.sock") != "/var/run/docker.sock":
        raise ValueError("The complete starter requires the local /var/run/docker.sock")
    os.environ["DEBIAN_FRONTEND"] = "noninteractive"
    run("apt-get", "update")
    run("apt-get", "install", "-y", "--no-install-recommends", *packages)
    # Keep existing engines and daemon settings; never remove conflicting packages.
    if not shutil.which("docker"):
        run("apt-get", "install", "-y", "docker.io")
    run("systemctl", "enable", "--now", "docker")
    env = {**os.environ, "DOCKER_HOST": "unix:///var/run/docker.sock"}
    env.pop("DOCKER_CONTEXT", None)
    subprocess.run(["docker", "info"], env=env, check=True, stdout=subprocess.DEVNULL)
    run(
        python,
        "-c",
        "import sys; assert (3,12) <= sys.version_info[:2] < (3,14), 'Python 3.12 or 3.13 required'",
    )
    if platform.machine() == "aarch64":
        run("update-binfmts", "--enable", "qemu-x86_64")
        entries = list(Path("/proc/sys/fs/binfmt_misc").glob("*x86_64*"))
        if not any(p.read_text().startswith("enabled") for p in entries):
            raise ValueError("No enabled amd64 binfmt interpreter; SonarScanner needs it on ARM")
    return python


def validate_installation(args):
    # Validate input before downloading large scanner images or changing users.
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from infra.production.cli import deployment_config

    runtime = args.state / "runtime/runtime.json"
    if runtime.is_file():
        stored = json.loads(runtime.read_text())
        if args.domain and stored.get("APPSEC_FRONTEND_URL") != "https://" + args.domain:
            raise ValueError("Domain differs from existing installation; migrate explicitly")
        if args.admin_username:
            admin = json.loads((args.state / "runtime/admin.json").read_text())
            if admin["username"] != args.admin_username:
                raise ValueError("Administrator already exists; manage users in the UI")
    else:
        if (args.state / "ca").exists():
            raise ValueError("Incomplete existing configuration; recover without replacing keys")
        deployment_config(args)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="Report package plan without changing the host"
    )
    parser.add_argument("--state", type=Path)
    parser.add_argument("--domain")
    parser.add_argument("--admin-username")
    parser.add_argument(
        "--config", type=Path, default=Path(__file__).resolve().parents[2] / "config.json"
    )
    args = parser.parse_args()
    try:
        if args.check:
            print(package_plan(platform.freedesktop_os_release(), platform.machine()))
        else:
            if args.state:
                validate_installation(args)
            prepare()
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        parser.exit(2, f"Host preparation failed: {exc}\n")


if __name__ == "__main__":
    main()
