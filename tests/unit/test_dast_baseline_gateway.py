import io
from pathlib import Path
from types import SimpleNamespace

import pytest

from services.dast.zap_wrapper import Boundary


@pytest.mark.parametrize(
    "method,path,body,allowed",
    [
        ("GET", "/health", b"", True),
        ("POST", "/health", b"{}", False),
        ("GET", "/other", b"", False),
        ("GET", "/health?extra=1", b"", False),
        ("GET", "https://other.invalid/health", b"", False),
    ],
)
def test_baseline_gateway_only_forwards_exact_approved_get(
    monkeypatch, method, path, body, allowed
):
    monkeypatch.syspath_prepend(str(Path("services/dast").resolve()))
    from services.dast.active import gateway_handler

    calls = []
    boundary = SimpleNamespace(
        identity=lambda: None,
        forwarded=0,
        fetch=lambda *args: calls.append(args) or (200, [], b"ok", 1),
    )
    config = {"controlled_baseline": True, "paths": ["/health"]}
    handler = object.__new__(gateway_handler(boundary, config))
    handler.path, handler.command = path, method
    handler.headers = {"Content-Length": str(len(body))}
    handler.rfile, handler.wfile = io.BytesIO(body), io.BytesIO()
    errors = []
    handler.send_error = errors.append
    handler.send_response_only = lambda *a: None
    handler.send_header = lambda *a: None
    handler.end_headers = lambda: None
    handler.forward()
    assert bool(calls) is allowed
    assert errors == ([] if allowed else [403])


def test_http_evidence_is_observed_and_credentials_redacted():
    boundary = object.__new__(Boundary)
    boundary.exchanges = {
        ("GET", "/health"): {
            "http_request": "GET /health",
            "http_response": "Status: 200\nContent-Type: token-secret",
        }
    }
    boundary._sensitive_values = {"token-secret"}
    alert = boundary.redact_alerts({"pluginId": "1", "url": "https://owned.internal/health"})
    assert alert["http_request"] == "GET /health"
    assert alert["http_response"] == "Status: 200\nContent-Type: [REDACTED]"
    absent = boundary.redact_alerts({"pluginId": "1", "url": "https://owned.internal/other"})
    assert "http_request" not in absent


def test_nuclei_gateway_keeps_rule_identity_stable():
    from services.dast.runtime import normalize

    lease = {
        "scanner": "nuclei",
        "origin": "http://appsec-target:8080",
        "profile": {"mode": "baseline"},
    }
    info = {
        "name": "Missing header",
        "severity": "medium",
        "classification": {"cwe-id": ["CWE-693"]},
    }
    old = {"template-id": "appsec-header", "matched-at": lease["origin"] + "/", "info": info}
    new = {
        "pluginId": "appsec-header",
        "url": lease["origin"] + "/",
        "name": "Missing header",
        "risk": "medium",
        "cweid": "693",
    }
    assert normalize(lease, [old]) == normalize(
        {**lease, "profile": {"mode": "baseline", "controlled_baseline": True}}, [new]
    )


@pytest.mark.parametrize('error,code', [
    (ValueError('request_scope'), 'request_scope'),
    (ValueError('private-token-and-path'), 'invalid_request'),
    (TimeoutError('private-address'), 'upstream_unavailable'),
    (BrokenPipeError(), 'connection_closed'),
    (RuntimeError('private-token'), 'gateway_failure'),
])
def test_active_gateway_records_bounded_failure_codes(monkeypatch, error, code):
    monkeypatch.syspath_prepend(str(Path('services/dast').resolve()))
    from services.dast.active import gateway_handler

    def fail(*args):
        raise error

    boundary = SimpleNamespace(identity=lambda: None, forwarded=0, fetch=fail)
    config = {}
    handler = object.__new__(gateway_handler(boundary, config))
    handler.path, handler.command, handler.headers = '/owned', 'GET', {}
    handler.rfile = io.BytesIO()
    errors = []
    handler.send_error = errors.append
    handler.forward()
    assert config['blocked_requests'] == 1
    assert config['blocked_reasons'] == {code: 1}
    assert errors == [403]
    handler.do_CONNECT()
    assert config['blocked_requests'] == 2
    assert config['blocked_reasons']['connect_forbidden'] == 1
