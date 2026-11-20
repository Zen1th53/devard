import hashlib
import json
from pathlib import Path

import pytest

from services.dast import runtime


def lease():
    rules = Path("scanners/adapters/nuclei/baseline.yaml")
    return {
        "run_id": "00000000-0000-4000-8000-000000000001",
        "scanner": "nuclei",
        "origin": "http://appsec-target:8080",
        "network": "appsec-dast-fixture",
        "target_container": "appsec-dast-target-fixture",
        "profile": {
            "image": "docker.io/projectdiscovery/nuclei@sha256:" + "a" * 64,
            "platform": "linux/arm64",
            "license_reviewed": True,
            "rules_sha256": hashlib.sha256(rules.read_bytes()).hexdigest(),
            "max_rps": 5,
        },
        "auth": {
            "type": "bearer",
            "value": "fixture-secret-not-in-argv",
            "verify_path": "/api/me",
            "identity_field": "user",
            "expected": "dast-user",
        },
        "openapi": {},
    }


def responses():
    return {
        "network": [{"internal": True}],
        "inspect": [
            {
                "State": {"Running": True},
                "HostConfig": {"PortBindings": {}},
                "NetworkSettings": {"Networks": {"appsec-dast-fixture": {}}},
            }
        ],
        "ps": [{"Names": ["appsec-dast-target-fixture"]}],
        "image": [
            {
                "Os": "linux",
                "Architecture": "arm64",
                "Digest": "sha256:" + "a" * 64,
                "RepoDigests": [],
            }
        ],
    }


def bind(monkeypatch, data):
    monkeypatch.setattr(
        runtime, "command", lambda args, timeout=15: json.dumps(data[args[0]]).encode()
    )


def test_runtime_checks_actual_internal_network_peers_and_pinned_profile(monkeypatch):
    data = responses()
    bind(monkeypatch, data)
    assert runtime.preflight(lease()).name == "baseline.yaml"
    data["network"][0]["internal"] = False
    with pytest.raises(runtime.BoundaryError, match="network_not_internal"):
        runtime.preflight(lease())
    data["network"][0]["internal"] = True
    data["ps"].append({"Names": ["unapproved-peer"]})
    with pytest.raises(runtime.BoundaryError, match="unexpected_network_peer"):
        runtime.preflight(lease())


@pytest.mark.parametrize(
    "change",
    [
        {"origin": "https://external.example"},
        {"origin": "http://appsec-target:8080@evil.invalid"},
        {"network": "host"},
        {"origin": "http://127.0.0.1:8000"},
        {"origin": "http://appsec-target:8080/?key=secret"},
    ],
)
def test_arbitrary_targets_and_network_modes_are_rejected_before_execution(monkeypatch, change):
    monkeypatch.setattr(
        runtime, "command", lambda *args, **kwargs: pytest.fail("No runtime calls allowed")
    )
    with pytest.raises(runtime.BoundaryError):
        runtime.preflight({**lease(), **change})


def test_target_ports_extra_networks_and_rule_change_fail_closed(monkeypatch):
    data = responses()
    bind(monkeypatch, data)
    data["inspect"][0]["HostConfig"]["PortBindings"] = {"8080/tcp": [{"HostPort": "8080"}]}
    with pytest.raises(runtime.BoundaryError, match="target_boundary_changed"):
        runtime.preflight(lease())
    data["inspect"][0]["HostConfig"]["PortBindings"] = {}
    data["inspect"][0]["NetworkSettings"]["Networks"]["podman"] = {}
    with pytest.raises(runtime.BoundaryError, match="target_boundary_changed"):
        runtime.preflight(lease())
    del data["inspect"][0]["NetworkSettings"]["Networks"]["podman"]
    modified = lease()
    modified["profile"]["rules_sha256"] = "b" * 64
    with pytest.raises(runtime.BoundaryError, match="scanner_rules_changed"):
        runtime.preflight(modified)


def test_container_is_bounded_and_does_not_receive_a_secret_in_argv(tmp_path):
    value = lease()
    args = runtime.argv(value, tmp_path, "appsec-dast-scan-test")
    assert value["auth"]["value"] not in str(args)
    for flag in [
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--pids-limit=256",
        "--memory=512m",
        "--cpus=1",
        "--pull=never",
        "--http-proxy=false",
    ]:
        assert flag in args
    assert "--privileged" not in args and "--network=host" not in args
    assert args[args.index("-rl") + 1] == "5" and args[args.index("-c") + 1] == "1"


def test_normalization_is_scoped_redacted_bounded_and_deduplicated():
    row = {
        "template-id": "rule",
        "matched-at": "http://appsec-target:8080/private?token=secret",
        "info": {
            "name": "Issue",
            "severity": "medium",
            "description": "Description",
            "classification": {"cwe-id": ["cwe-693"]},
        },
    }
    normalized = runtime.normalize(lease(), [row, row])
    assert len(normalized) == 1 and normalized[0]["endpoint"] == "http://appsec-target:8080/private"
    assert normalized[0]["cwe"] == "CWE-693"
    assert "secret" not in json.dumps(normalized)
    with pytest.raises(runtime.BoundaryError, match="out_of_scope_report"):
        runtime.normalize(lease(), [{**row, "matched-at": "http://foreign.invalid/"}])


def test_openapi_only_explicit_safe_get_paths_and_partial_for_unsupported_operations():
    value = lease()
    value["openapi"] = {
        "paths": {
            "/private": {"get": {}},
            "/users/{id}": {"get": {}},
            "/payments/charge": {"post": {}},
            "/logout": {"get": {}},
        }
    }
    urls, partial = runtime.paths(value)
    assert urls == ["/", "/private"] and partial


def test_openapi_scope_skips_gets_requiring_input_and_counts_each_omission():
    from services.dast.openapi_scope import classify

    spec = {
        "paths": {
            "/ready": {"get": {}, "head": {}, "query": {}, "x-owner": "team"},
            "/configured": {"parameters": [{"name": "q"}], "get": {}},
            "/body": {"get": {"requestBody": {}}},
            "/encoded%2fpath": {"get": {}},
            "/referenced": {"$ref": "#/components/pathItems/status"},
            "/inherited": {"get": {"$ref": "#/components/operations/status"}},
        }
    }
    scope = classify(spec)
    assert scope.eligible_gets == 1
    assert scope.skipped == {
        "unsupported_method": 2,
        "requires_input": 2,
        "nonliteral_path": 1,
        "unresolved_reference": 2,
    }
    assert runtime.paths({"openapi": spec}) == (["/", "/ready"], True)
