"""A different pool host must construct its own approved gateway before scanning."""

import pytest

from services.dast import environments, runtime


def test_pool_gateway_is_prepared_before_preflight(monkeypatch):
    events = []
    cfg = {"target_id": "a", "origin": "https://owned.example"}

    def provision(lease, check):
        assert lease is cfg
        events.append("provision")
        check()

    def preflight(lease):
        events.append("preflight")
        raise runtime.BoundaryError("stop-after-boundary")

    monkeypatch.setattr(environments, "provision", provision)
    monkeypatch.setattr(runtime, "preflight", preflight)
    with pytest.raises(runtime.BoundaryError):
        runtime.scan({"pool_provision": cfg}, lambda: events.append("check"))
    assert events == ["check", "provision", "check", "preflight"]


def test_gateway_failure_never_starts_scanner(monkeypatch):
    def fail(*args):
        raise ValueError("destination_not_allowed")

    monkeypatch.setattr(environments, "provision", fail)
    monkeypatch.setattr(
        runtime, "preflight", lambda *_: pytest.fail("scanner started without gateway")
    )
    with pytest.raises(ValueError, match="destination_not_allowed"):
        runtime.scan({"pool_provision": {}})
