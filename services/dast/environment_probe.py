"""Real checks executed inside the selected runner's isolated environment network."""

import json
import socket
import ssl
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from auth_workflow import AuthWorkflowFailure
from network_gateway import DestinationDenied
from zap_wrapper import Boundary


def probe(config):
    checks = []

    def add(kind, status, code):
        checks.append({"kind": kind, "status": status, "code": code})

    host = "appsec-target"
    try:
        socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        add("dns", "passed", "dns_ready")
    except OSError:
        add("dns", "failed", "dns_failed")
        return checks
    try:
        boundary = Boundary({**config, "auth": None})
        status, headers, _, _ = boundary.fetch(config.get("health_path", "/"))
        if 300 <= status < 400:
            for key, value in headers:
                if key.lower() == "location":
                    target = urlsplit(urljoin(config["origin"], value))
                    source = urlsplit(config["origin"])
                    if (target.scheme, target.netloc) != (source.scheme, source.netloc):
                        raise DestinationDenied("destination_not_allowed")
        if not (200 <= status < 400 or status in {401, 403}):
            add("application", "failed", "application_unreachable")
        else:
            add("application", "passed", "application_ready")
        add(
            "tls",
            "passed" if boundary.tls else "skipped",
            "tls_verified" if boundary.tls else "tls_not_applicable",
        )
    except DestinationDenied:
        add("application", "failed", "destination_not_allowed")
        return checks
    except (ssl.SSLError, ValueError, KeyError):
        add("tls", "failed", "tls_failed")
        return checks
    except OSError:
        add("application", "failed", "application_unreachable")
        return checks
    if not config.get("auth"):
        add("auth", "skipped", "auth_not_required")
    else:
        try:
            authenticated = Boundary(config)
            authenticated.login()
            authenticated.identity(True)
            add("auth", "passed", "auth_verified")
        except AuthWorkflowFailure as error:
            add("auth", "failed", error.code)
        except Exception:
            add("auth", "failed", "auth_failed")
    return checks


if __name__ == "__main__":
    try:
        result = probe(json.loads(Path("/work/config.json").read_text()))
    except Exception:
        result = [{"kind": "network", "status": "failed", "code": "configuration_invalid"}]
    print(json.dumps(result))
