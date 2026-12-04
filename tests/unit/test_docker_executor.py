import json
import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from services.containers import process, watchdog

IMAGE = "scanner@sha256:" + "a" * 64


@pytest.fixture
def docker(monkeypatch, tmp_path):
    monkeypatch.setenv("ASOC_CONTAINER_ENGINE", "docker")
    heartbeat = tmp_path / "heartbeat"
    heartbeat.touch()
    monkeypatch.setenv("DEVARD_WATCHDOG_HEARTBEAT", str(heartbeat))
    return heartbeat


def test_native_is_unchanged(monkeypatch):
    monkeypatch.delenv("ASOC_CONTAINER_ENGINE", raising=False)
    args = ["podman", "run", "--timeout=10", IMAGE, "--timeout=30"]
    assert process.argv(args) == args


def test_deadline_preserves_scanner_arguments_and_isolation(docker):
    args = process.argv(
        [
            "podman",
            "run",
            "--timeout",
            "10",
            "--network=none",
            "--read-only",
            "--read-only-tmpfs=false",
            "--http-proxy=false",
            "--cap-drop=ALL",
            "--memory=1g",
            "--pids-limit=32",
            "--volume",
            "/jobs:/input:ro,Z",
            IMAGE,
            "--timeout=30",
        ]
    )
    assert args[0] == "docker"
    assert "--timeout=30" in args
    assert "--network=none" in args and "--read-only" in args
    assert "--cap-drop=ALL" in args and "--memory=1g" in args and "--pids-limit=32" in args
    assert "/jobs:/input:ro,z" in args
    deadline = next(x for x in args if x.startswith("devard.expires="))
    assert time.time() < float(deadline.split("=")[1]) <= time.time() + 10
    assert "--privileged" not in args


def test_missing_watchdog_refuses_scanner(docker):
    os.utime(docker, (0, 0))
    with pytest.raises(RuntimeError, match="watchdog"):
        process.argv(["podman", "run", "--timeout=60", IMAGE])


def test_docker_container_listing_normalized(docker, monkeypatch):
    row = {"ID": "abc", "Labels": "appsec.owner=worker,appsec.deadline=2030-01-01T00:00:00Z"}
    monkeypatch.setattr(
        process._subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(stdout=json.dumps(row).encode(), returncode=0),
    )
    value = process.run(["podman", "ps", "--format=json"], stdout=process.PIPE)
    normalized = json.loads(value.stdout)[0]
    assert normalized["Id"] == "abc"
    assert normalized["Labels"]["appsec.owner"] == "worker"


def test_watchdog_removes_only_expired_selected_containers(monkeypatch):
    calls = []

    def output(args, **kwargs):
        assert args == ["docker", "ps", "-aq", "--filter", "label=devard.expires"]
        return b"expired\nlive\n"

    def run(args, **kwargs):
        calls.append(args)
        deadline = 9 if args[-1] == "expired" else 11
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps([{"Config": {"Labels": {"devard.expires": str(deadline)}}}]).encode(),
        )

    monkeypatch.setattr(watchdog.subprocess, "check_output", output)
    monkeypatch.setattr(watchdog.subprocess, "run", run)
    watchdog.sweep(now=10)
    assert ["docker", "rm", "-f", "expired"] in calls
    assert ["docker", "rm", "-f", "live"] not in calls


def test_executor_manifest_keeps_socket_out_of_application(tmp_path, monkeypatch):
    from infra.production import containers

    (tmp_path / "runtime").mkdir()
    (tmp_path / "runtime/runtime.json").write_text(
        json.dumps({"APPSEC_FRONTEND_URL": "https://devard.example.com"})
    )
    (tmp_path / "starter-host-address").write_text("172.17.0.1")
    monkeypatch.setattr(
        containers,
        "manifest",
        lambda *a: {
            "services": {"api": {"volumes": ["/runtime:/runtime:ro"]}, "web": {}},
            "networks": {"outbound": {}},
        },
    )
    original = Path.stat
    monkeypatch.setattr(
        Path,
        "stat",
        lambda path, *a, **kw: (
            SimpleNamespace(st_gid=998)
            if str(path) == "/var/run/docker.sock"
            else original(path, *a, **kw)
        ),
    )
    doc = containers.executor_manifest(tmp_path)
    for name in ("api", "web"):
        assert "docker.sock" not in json.dumps(doc["services"][name])
    for name in ("static-runner", "dast-runner", "sonar-runner"):
        service = doc["services"][name]
        assert service["user"] == "1000:1000"
        assert service["cap_drop"] == ["ALL"]
        assert service["read_only"] is True
        assert not service.get("privileged")
        assert service["depends_on"]["executor-watchdog"]["condition"] == "service_healthy"


@pytest.mark.parametrize("image", [IMAGE, "local-build:tag", "sha256:" + "b" * 64])
def test_application_argv_is_never_translated(docker, image):
    suffix = [image, "--timeout", "10", "--http-proxy=false", "--read-only-tmpfs=false"]
    result = process.argv(["podman", "run", "--name", "job", "--timeout=15", *suffix])
    assert result[-len(suffix) :] == suffix


@pytest.mark.parametrize("kind", ["container", "image", "network", "volume"])
def test_existence_probe_never_dumps_environment(docker, kind):
    args = process.argv(["podman", kind, "exists", "name"])
    assert any(value.startswith("--format={{.") for value in args)
    assert "Env" not in " ".join(args)
