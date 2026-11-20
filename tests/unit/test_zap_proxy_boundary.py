import http.client
import threading
from http.server import ThreadingHTTPServer

import pytest

from services.dast.zap_wrapper import Boundary, proxy_handler


@pytest.mark.parametrize("method", ["HEAD", "OPTIONS", "POST", "PUT", "DELETE"])
def test_non_get_engine_requests_never_reach_target(method):
    boundary = Boundary({"origin": "http://appsec-target:8080", "paths": ["/"], "max_rps": 5})
    forwarded = []
    boundary.fetch = lambda *args, **kwargs: forwarded.append((args, kwargs))
    boundary.identity = lambda *args, **kwargs: None
    server = ThreadingHTTPServer(("127.0.0.1", 0), proxy_handler(boundary))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=2)
        connection.request(method, "http://appsec-target:8080/")
        response = connection.getresponse()
        response.read()
        connection.close()
        assert response.status in {403, 501}
        assert not forwarded
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_only_approved_get_is_forwarded_and_redirect_origin_is_denied():
    boundary = Boundary(
        {"origin": "http://appsec-target:8080", "paths": ["/approved"], "max_rps": 5}
    )
    forwarded = []

    def fetch(path, method="GET", headers=None):
        forwarded.append((path, method))
        return 200, [("Content-Type", "text/plain")], b"approved", 1

    boundary.fetch = fetch
    boundary.identity = lambda *args, **kwargs: None
    server = ThreadingHTTPServer(("127.0.0.1", 0), proxy_handler(boundary))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        for target, status in [
            ("http://appsec-target:8080/approved", 200),
            ("http://foreign-target/approved", 403),
            ("http://appsec-target:8080/not-approved", 403),
        ]:
            connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=2)
            connection.request("GET", target)
            response = connection.getresponse()
            response.read()
            connection.close()
            assert response.status == status
        assert forwarded == [("/approved", "GET")]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
