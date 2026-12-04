import socket
from types import SimpleNamespace

import pytest

from services.dast import network_gateway as gateway
from services.dast import runtime
from services.dast.zap_wrapper import Boundary


def answer(ip):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    return (family, socket.SOCK_STREAM, 6, "", (ip, 443))


@pytest.mark.parametrize(
    "ip",
    ["127.0.0.1", "169.254.169.254", "224.0.0.1", "0.0.0.0", "::1", "fe80::1", "::ffff:127.0.0.1"],
)
def test_even_broad_cidr_cannot_reach_metadata_loopback_or_multicast(monkeypatch, ip):
    monkeypatch.setattr(gateway.socket, "getaddrinfo", lambda *a, **k: [answer(ip)])
    with pytest.raises(gateway.DestinationDenied, match="destination_not_allowed"):
        gateway.resolve_allowed("https://qa.internal", ["0.0.0.0/0", "::/0"])


def test_dns_all_answers_are_checked_and_socket_uses_validated_numeric_ip(monkeypatch):
    answers = [answer("10.22.1.7")]
    calls = []
    monkeypatch.setattr(gateway.socket, "getaddrinfo", lambda *a, **k: answers)

    class Socket:
        def settimeout(self, value):
            pass

        def connect(self, address):
            calls.append(address)

        def close(self):
            pass

    monkeypatch.setattr(gateway.socket, "socket", lambda *a: Socket())
    gateway.connect_allowed("https://qa.internal", ["10.22.0.0/16"])
    assert calls == [("10.22.1.7", 443)]
    answers.append(answer("192.168.100.10"))
    with pytest.raises(gateway.DestinationDenied):
        gateway.connect_allowed("https://qa.internal", ["10.22.0.0/16"])
    assert len(calls) == 1


@pytest.mark.parametrize(
    "origin",
    [
        "file:///etc/passwd",
        "https://user:pass@qa.internal",
        "https://qa.internal?x=1",
        "https://qa.internal/path",
        "http://qa.internal:0",
        "http://qa.internal\\evil",
    ],
)
def test_origin_is_concrete_authority_without_credentials_or_path(origin):
    with pytest.raises(ValueError):
        gateway.origin_parts(origin)


def test_connect_handler_refuses_different_authority_without_dns_or_socket(monkeypatch):
    cls = gateway.handler({"origin": "https://qa.internal", "allowed_cidrs": ["10.0.0.0/8"]})
    obj = object.__new__(cls)
    obj.path = "metadata.internal:443"
    errors = []
    obj.send_error = errors.append
    monkeypatch.setattr(
        gateway, "connect_allowed", lambda *a: pytest.fail("Outside authority contacted")
    )
    obj.do_CONNECT()
    assert errors == [403]


def test_boundary_connects_to_gateway_but_verifies_real_hostname_with_tls(monkeypatch):
    from services.dast import zap_wrapper

    calls = []

    class TLS:
        minimum_version = None

        def load_verify_locations(self, **kwargs):
            calls.append(("ca", kwargs))

    tls = TLS()

    class Connection:
        def __init__(self, host, port, context=None, **kwargs):
            calls.append(("connect", host, port, context))

        def set_tunnel(self, host, port):
            calls.append(("tunnel", host, port))

        def request(self, method, path, headers, body):
            calls.append(("request", method, path))

        def getresponse(self):
            return SimpleNamespace(status=200, read=lambda n: b"{}", getheaders=lambda: [])

        def close(self):
            pass

    monkeypatch.setattr(zap_wrapper.ssl, "create_default_context", lambda: tls)
    monkeypatch.setattr(zap_wrapper.http.client, "HTTPSConnection", Connection)
    boundary = Boundary(
        {
            "origin": "https://qa.internal:9443",
            "connection": {
                "mode": "existing",
                "gateway_host": "appsec-target",
                "gateway_port": 8080,
            },
            "max_rps": 5,
            "paths": ["/"],
            "tls_ca_pem": "private-ca",
        }
    )
    assert boundary.fetch("/health")[0] == 200
    assert ("connect", "appsec-target", 8080, tls) in calls
    assert ("tunnel", "qa.internal", 9443) in calls
    assert ("ca", {"cadata": "private-ca"}) in calls


def test_docker_translation_preserves_isolation_and_watchdog_deadline(monkeypatch, tmp_path):
    monkeypatch.setenv("ASOC_CONTAINER_ENGINE", "docker")
    heartbeat = tmp_path / "heartbeat"
    heartbeat.touch()
    monkeypatch.setenv("DEVARD_WATCHDOG_HEARTBEAT", str(heartbeat))
    result = runtime.engine_args(
        [
            "run",
            "--http-proxy=false",
            "--userns=keep-id",
            "--timeout=60",
            "--network",
            "appsec-dast-env-test",
            "--cap-drop=ALL",
            "--read-only",
            "image",
        ]
    )
    assert result[2] == "--label"
    assert result[3].startswith("devard.expires=")
    assert result[5] == "devard.executor=legacy"
    assert result[:2] + result[6:] == [
        "docker",
        "run",
        "--network",
        "appsec-dast-env-test",
        "--cap-drop=ALL",
        "--read-only",
        "image",
    ]
