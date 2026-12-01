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
