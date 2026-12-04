"""Host bootstrap invariants: refuse unsupported kernels before installing packages."""

import importlib.util
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("devard_host", ROOT / "deploy/single-host/host.py")
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)


@pytest.mark.parametrize("distro,version", [("ubuntu", "24.04"), ("debian", "13")])
@pytest.mark.parametrize("arch", ["x86_64", "aarch64"])
def test_packages_cover_clean_supported_host(distro, version, arch):
    manager, python, packages = host.package_plan({"ID": distro, "VERSION_ID": version}, arch)
    assert manager == "apt" and python == "python3"
    assert {"python3-venv", "uidmap", "dbus-user-session", "netavark", "aardvark-dns"} <= set(
        packages
    )
    assert ("qemu-user-static" in packages) == (arch == "aarch64")


@pytest.mark.parametrize(
    "release,arch",
    [
        ({"ID": "ubuntu", "VERSION_ID": "22.04"}, "x86_64"),
        ({"ID": "debian", "VERSION_ID": "12"}, "aarch64"),
        ({"ID": "alpine", "VERSION_ID": "3.22"}, "x86_64"),
        ({"ID": "ubuntu", "VERSION_ID": "24.04"}, "armv7l"),
    ],
)
def test_reject_unprepared_combinations(release, arch):
    with pytest.raises(ValueError):
        host.package_plan(release, arch)


def fake_host(monkeypatch, *, docker=True, cgroup=True, enforcing=False):
    calls = []
    monkeypatch.setattr(host.platform, "system", lambda: "Linux")
    monkeypatch.setattr(host.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(
        host.platform, "freedesktop_os_release", lambda: {"ID": "ubuntu", "VERSION_ID": "24.04"}
    )
    monkeypatch.setattr(host.os, "geteuid", lambda: 0)
    monkeypatch.setattr(host.Path, "is_dir", lambda self: True)
    monkeypatch.setattr(host.Path, "exists", lambda self: cgroup)
    monkeypatch.setattr(
        host.shutil,
        "which",
        lambda name: (
            "/usr/bin/" + name
            if (name == "docker" and docker) or (name == "getenforce" and enforcing)
            else None
        ),
    )
    monkeypatch.setattr(host.subprocess, "check_output", lambda *a, **kw: "Enforcing\n")
    monkeypatch.setattr(host.subprocess, "run", lambda args, **kwargs: calls.append((args, kwargs)))
    monkeypatch.delenv("DEVARD_DOCKER_SOCKET", raising=False)
    return calls


def test_installer_pins_local_daemon(monkeypatch):
    calls = fake_host(monkeypatch)
    monkeypatch.setenv("DOCKER_CONTEXT", "remote-production")
    monkeypatch.setenv("DOCKER_HOST", "ssh://remote-production")
    host.prepare()
    assert list(calls[0][0]) == ["docker", "info"]
    _, kwargs = calls[0]
    assert kwargs["env"]["DOCKER_HOST"] == "unix:///var/run/docker.sock"
    assert "DOCKER_CONTEXT" not in kwargs["env"]


def test_missing_docker_fails_before_any_changes(monkeypatch):
    calls = fake_host(monkeypatch, docker=False)
    with pytest.raises(ValueError, match="Install and start Docker"):
        host.prepare()
    assert calls == []


def test_preserve_existing_docker_installation(monkeypatch):
    calls = fake_host(monkeypatch, docker=True)
    host.prepare()
    assert not any("docker.io" in args for args, _ in calls)
    assert not any("remove" in args or "purge" in args for args, _ in calls)


@pytest.mark.parametrize(
    "options,error", [({"cgroup": False}, "cgroup v2"), ({"enforcing": True}, "SELinux")]
)
def test_kernel_restrictions_fail_without_package_changes(monkeypatch, options, error):
    calls = fake_host(monkeypatch, **options)
    with pytest.raises(ValueError, match=error):
        host.prepare()
    assert calls == []


def test_package_failure_stops_before_daemon_changes(monkeypatch):
    calls = fake_host(monkeypatch)

    def fail(args, **kwargs):
        calls.append(args)
        if list(args) != ["docker", "info"]:
            raise subprocess.CalledProcessError(100, args)

    monkeypatch.setattr(host.subprocess, "run", fail)
    with pytest.raises(subprocess.CalledProcessError):
        host.prepare()
    assert calls == [["docker", "info"], ("apt-get", "update")]


def test_shell_launchers_parse_and_help_without_host_changes():
    for name in ("install.sh", "devard", "deploy/single-host/start"):
        subprocess.run(["sh", "-n", str(ROOT / name)], check=True)
    result = subprocess.run(
        ["sh", str(ROOT / "install.sh"), "--help"], capture_output=True, text=True, check=True
    )
    assert "Docker Engine must already be installed" in result.stdout


def test_invalid_initial_config_creates_no_state(tmp_path):
    from argparse import Namespace

    args = Namespace(
        state=tmp_path / "state",
        domain="https://wrong/path",
        admin_username=None,
        config=tmp_path / "config.json",
    )
    with pytest.raises(ValueError, match="domain"):
        host.validate_installation(args)
    assert not args.state.exists()


def test_existing_domain_cannot_be_changed_by_retry(tmp_path):
    from argparse import Namespace

    args = Namespace(
        state=tmp_path,
        domain="other.company.test",
        admin_username=None,
        config=tmp_path / "config.json",
    )
    (tmp_path / "runtime").mkdir()
    runtime = tmp_path / "runtime/runtime.json"
    original = '{"APPSEC_FRONTEND_URL":"https://devard.company.test"}'
    runtime.write_text(original)
    with pytest.raises(ValueError, match="Domain differs"):
        host.validate_installation(args)
    assert runtime.read_text() == original


def test_unavailable_daemon_does_not_install_packages(monkeypatch):
    calls = fake_host(monkeypatch)

    def fail(args, **kwargs):
        calls.append(args)
        raise subprocess.CalledProcessError(1, args)

    monkeypatch.setattr(host.subprocess, "run", fail)
    with pytest.raises(subprocess.CalledProcessError):
        host.prepare()
    assert calls == [["docker", "info"]]
