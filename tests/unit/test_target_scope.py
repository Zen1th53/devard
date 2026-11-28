import pytest

from services.dast.target_scope import permits, validate

POLICY = {"methods": ["GET", "POST"], "allow_paths": ["/api/*"], "deny_paths": ["/api/admin/*"]}


@pytest.mark.parametrize(
    "method,path,expected",
    [
        ("GET", "/api/orders/123", True),
        ("POST", "/api/orders", True),
        ("DELETE", "/api/orders/123", False),
        ("GET", "/api/admin/users", False),
        ("GET", "/api/%61dmin/users", False),
        ("GET", "/api/%2561dmin/users", False),
        ("GET", "/api/../admin", False),
        ("GET", "//foreign/api/orders", False),
        ("GET", "https://foreign/api/orders", False),
        ("GET", "/api/orders?q=1", True),
    ],
)
def test_resolved_request_boundary(method, path, expected):
    assert permits(POLICY, method, path) is expected


def test_parameters_and_deny_priority():
    policy = {
        "methods": ["GET"],
        "allow_paths": ["/orders/{orderId}"],
        "deny_paths": ["/orders/private"],
    }
    assert permits(policy, "GET", "/orders/123")
    assert not permits(policy, "GET", "/orders/private")
    assert not permits(policy, "GET", "/orders/123/items")
    with pytest.raises(ValueError):
        validate({**policy, "allow_paths": ["https://other/*"]})


def test_boundary_rejects_before_opening_connection():
    from services.dast.zap_wrapper import Boundary

    boundary = object.__new__(Boundary)
    boundary.target_scope = POLICY
    # No lock, credentials, socket or TLS context are installed: the request must
    # fail at the scope check before any of those can be touched.
    with pytest.raises(ValueError, match="request_scope"):
        boundary._fetch("/api/admin/users", "POST", {}, b"{}")
