import json
from pathlib import Path

from infra.production.helm_resources import TARGET, render, resources


def test_helm_template_is_generated_from_current_services():
    assert TARGET.read_text() == render()


def test_kubernetes_workloads_never_receive_host_engine_or_api_permissions():
    objects = resources()
    workloads = [x for x in objects if x["kind"] in {"Deployment", "Job"}]
    assert len(workloads) == 13
    for obj in workloads:
        spec = obj["spec"]["template"]["spec"]
        assert spec["automountServiceAccountToken"] is False
        assert spec["nodeSelector"]["kubernetes.io/hostname"]
        assert all("hostPath" not in v for v in spec["volumes"])
        for container in spec["containers"]:
            assert container["securityContext"]["allowPrivilegeEscalation"] is False
            assert container["securityContext"]["capabilities"]["drop"] == ["ALL"]
            assert "/var/run/docker.sock" not in json.dumps(container)
    assert not any(x["kind"] in {"Role", "ClusterRole", "RoleBinding"} for x in objects)


def test_kubernetes_persistent_data_retained_and_network_edges_scoped():
    objects = resources()
    pvcs = [x for x in objects if x["kind"] == "PersistentVolumeClaim"]
    assert len(pvcs) == 4
    assert all(x["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep" for x in pvcs)
    policies = {x["metadata"]["name"]: x for x in objects if x["kind"] == "NetworkPolicy"}
    peers = policies["api"]["spec"]["ingress"]
    assert all(rule["ports"] == [{"protocol": "TCP", "port": 8000}] for rule in peers)
    assert "namespaceSelector" in policies["web"]["spec"]["ingress"][0]["from"][0]


def test_docker_launcher_has_no_host_python_dependency():
    root = Path(__file__).resolve().parents[2]
    script = (root / "deploy/docker/devard-docker").read_text()
    assert "python3 " not in script
    assert "readonly" in script
    assert "DEVARD_STATE" in script
    assert '--state "$STATE"' in script


def test_bootstrap_uses_valid_internal_dns_and_retains_keys(tmp_path, monkeypatch):
    from infra.ops.runtime_policy import validate_runtime
    from infra.production.kubernetes import bootstrap

    monkeypatch.setenv("POD_NAMESPACE", "acceptance")
    monkeypatch.setenv("EXPECTED_DOMAIN", "devard.acceptance.invalid")
    monkeypatch.setattr("os.chown", lambda *args: None)
    config = {"domain": "devard.acceptance.invalid", "admin_username": "admin"}
    bootstrap(tmp_path, config)
    runtime_path = tmp_path / "runtime/runtime.json"
    before = runtime_path.read_bytes()
    runtime = json.loads(before)
    runtime["PGSSLROOTCERT"] = str(tmp_path / "runtime/ca.crt")
    runtime["AWS_CA_BUNDLE"] = str(tmp_path / "runtime/ca.crt")
    validate_runtime(runtime)
    assert runtime["APPSEC_S3_ENDPOINT"] == "https://objects.acceptance.svc:8333"
    assert "objects.acceptance.svc" in (tmp_path / "ca/objects.ext").read_text()
    bootstrap(tmp_path, config)
    assert runtime_path.read_bytes() == before
    assert (tmp_path / "runtime/runtime.json").stat().st_mode & 0o077 == 0


def test_first_install_from_domain_and_repeat_preserves_state(tmp_path, monkeypatch):
    from argparse import Namespace

    from infra.production import cli

    args = Namespace(
        state=tmp_path / "state",
        config=tmp_path / "absent.json",
        action="deploy",
        domain="security.company.test",
        admin_username=None,
    )
    calls = []
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)

    def configure(state, config):
        calls.append(config)
        (state / "runtime").mkdir(parents=True)
        (state / "runtime/runtime.json").write_text(
            json.dumps({"APPSEC_FRONTEND_URL": "https://" + config["domain"]})
        )

    monkeypatch.setattr(cli, "configure", configure)
    cli.ensure_deployment_state(args)
    cli.ensure_deployment_state(args)
    assert calls == [
        {"domain": args.domain, "admin_username": "devard-admin", "auth_mode": "local"}
    ]
    assert not args.config.exists()
    args.domain = "different.company.test"
    import pytest

    with pytest.raises(ValueError, match="Domain differs"):
        cli.ensure_deployment_state(args)
    assert len(calls) == 1


def test_one_command_rejects_ambiguous_and_partial_configuration(tmp_path, monkeypatch):
    from argparse import Namespace

    import pytest

    from infra.production import cli

    args = Namespace(
        state=tmp_path / "state",
        config=tmp_path / "config.json",
        action="deploy",
        domain="security.company.test",
        admin_username=None,
    )
    args.config.write_text("{}")
    with pytest.raises(ValueError, match="not both"):
        cli.deployment_config(args)
    args.config.unlink()
    args.domain = None
    with pytest.raises(ValueError, match="First installation"):
        cli.deployment_config(args)
    (args.state / "ca").mkdir(parents=True)
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    with pytest.raises(ValueError, match="Incomplete existing"):
        cli.ensure_deployment_state(args)


def test_domain_bootstrap_generates_private_credentials_without_config_file(tmp_path, monkeypatch):
    from argparse import Namespace

    from infra.production import cli

    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    monkeypatch.setattr(cli.os, "chown", lambda *args: None)
    args = Namespace(
        state=tmp_path / "state",
        config=tmp_path / "config.json",
        action="deploy",
        domain="devard.company.test",
        admin_username="first-admin",
    )
    cli.ensure_deployment_state(args)
    credentials = args.state / "initial-access.txt"
    before = credentials.read_bytes()
    runtime = args.state / "runtime/runtime.json"
    runtime_before = runtime.read_bytes()
    assert "Login: first-admin" in before.decode()
    assert credentials.stat().st_mode & 0o077 == 0
    assert json.loads(runtime_before)["APPSEC_FRONTEND_URL"] == "https://devard.company.test"
    assert not args.config.exists()
    cli.ensure_deployment_state(args)
    assert credentials.read_bytes() == before
    assert runtime.read_bytes() == runtime_before


def test_starter_profiles_refuse_operator_profile_replacement(tmp_path, monkeypatch):
    import pytest

    from infra.production.starter_profiles import IMAGES, install

    monkeypatch.setattr("os.chown", lambda *args: None)
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    path = runtime / "runtime.json"
    path.write_text(json.dumps({"APPSEC_SCANNER_PROFILE": "/runtime/operator.json"}))
    original = path.read_bytes()
    source = tmp_path / "profile.json"
    source.write_text(
        json.dumps(
            {
                "image": IMAGES["semgrep"],
                "additional_scanners": {s: {"image": IMAGES[s]} for s in IMAGES if s != "semgrep"},
            }
        )
    )
    with pytest.raises(ValueError, match="operator-managed"):
        install(tmp_path, source)
    assert path.read_bytes() == original


def test_starter_reuses_fresh_v6_database_and_records_actual_schema(tmp_path, monkeypatch):
    import hashlib
    from datetime import datetime, timezone

    from infra.production.starter_profiles import prepare_database

    cache = tmp_path / "grype-db-existing" / "6"
    cache.mkdir(parents=True)
    (cache / "vulnerability.db").write_bytes(b"fixture database")
    metadata = {
        "valid": True,
        "schemaVersion": "v6.1.10",
        "built": datetime.now(timezone.utc).isoformat(),
        "from": "https://grype.anchore.io/database",
    }
    commands = []

    def status(command, **kwargs):
        commands.append(command)
        return json.dumps(metadata).encode()

    monkeypatch.setattr("infra.production.starter_profiles.subprocess.check_output", status)
    monkeypatch.setattr(
        "infra.production.starter_profiles.subprocess.run",
        lambda *a, **kw: (_ for _ in ()).throw(
            AssertionError("fresh snapshot must not be mutated")
        ),
    )
    profile = {"image": "pinned-test-image"}
    prepare_database(profile, tmp_path)
    assert profile["database_schema"] == "v6.1.10"
    assert profile["database_sha256"] == hashlib.sha256(b"fixture database").hexdigest()
    assert all("--network=none" in command for command in commands)
