import copy
import json

import pytest

from services.dast import environments as env
from services.dast import runtime

TARGET = "00000000-0000-4000-8000-000000000123"
IMAGE = "sha256:" + "a" * 64


@pytest.fixture
def machine(monkeypatch, tmp_path):
    monkeypatch.setenv("ASOC_ENVIRONMENT_ROOT", str(tmp_path))
    state = {"networks": {}, "containers": {}, "calls": []}

    def command(args, timeout=15):
        state["calls"].append(args)
        if args[:2] == ["image", "inspect"]:
            return json.dumps([{"Id": IMAGE.removeprefix("sha256:"), "Os": "linux"}]).encode()
        if args[:2] == ["network", "inspect"]:
            if args[2] not in state["networks"]:
                raise runtime.BoundaryError("runtime_unavailable")
            return json.dumps([state["networks"][args[2]]]).encode()
        if args[:2] == ["network", "create"]:
            state["networks"][args[-1]] = {
                "internal": "--internal" in args,
                "Labels": {"appsec.environment": TARGET},
            }
            return b""
        if args[0] == "inspect":
            if args[1] not in state["containers"]:
                raise runtime.BoundaryError("runtime_unavailable")
            return json.dumps([state["containers"][args[1]]]).encode()
        if args[0] == "run":
            labels = dict(args[i + 1].split("=", 1) for i, a in enumerate(args) if a == "--label")
            state["containers"][args[args.index("--name") + 1]] = {
                "Config": {"Labels": labels},
                "Image": IMAGE,
                "State": {"Running": True},
                "HostConfig": {"PortBindings": {}},
                "NetworkSettings": {"Networks": {args[args.index("--network") + 1]: {}}},
            }
            return b"container"
        if args[:2] == ["rm", "--force"]:
            del state["containers"][args[2]]
            return b""
        raise AssertionError(args)

    monkeypatch.setattr(runtime, "command", command)
    return state


def lease():
    return {
        "target_id": TARGET,
        "revision": 1,
        "origin": "http://appsec-target:8080",
        "configuration": {"application": {"image": IMAGE, "port": 8080, "health_path": "/"}},
        "template": {"mode": "local_docker", "runtime_image": IMAGE, "allowed_images": [IMAGE]},
    }


def test_local_provision_is_pinned_isolated_idempotent_and_revision_bound(machine):
    first, _ = env.provision(lease())
    assert first["network"] == "appsec-dast-env-" + TARGET.replace("-", "")
    assert machine["networks"][first["network"]]["internal"]
    run = next(c for c in machine["calls"] if c[0] == "run")
    assert "--publish" not in run and "--cap-drop=ALL" in run and "--pull=never" in run
    env.provision(lease())
    assert len([c for c in machine["calls"] if c[0] == "run"]) == 1
    env.provision({**lease(), "revision": 2})
    assert len([c for c in machine["calls"] if c[0] == "run"]) == 2
    assert (
        machine["containers"][first["target_container"]]["Config"]["Labels"]["appsec.revision"]
        == "2"
    )


def test_foreign_named_container_is_never_removed(machine):
    binding, _ = env.provision(lease())
    machine["containers"][binding["target_container"]]["Config"]["Labels"]["appsec.environment"] = (
        "foreign"
    )
    with pytest.raises(ValueError, match="network_boundary_changed"):
        env.provision({**lease(), "revision": 2})
    assert not any(c[0] == "rm" for c in machine["calls"])


def test_unapproved_image_and_noninternal_network_fail_before_application_start(machine):
    changed = copy.deepcopy(lease())
    changed["configuration"]["application"]["image"] = "sha256:" + "b" * 64
    with pytest.raises(ValueError, match="configuration_invalid"):
        env.provision(changed)
    assert not any(c[0] == "run" for c in machine["calls"])
    network, _, _ = env.names(TARGET)
    machine["networks"][network]["internal"] = False
    with pytest.raises(ValueError, match="network_boundary_changed"):
        env.provision(lease())
