"""Fixed-origin CONNECT gateway. Scanner peers have no direct egress network."""

import ipaddress
import json
import select
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


class DestinationDenied(ValueError):
    pass


def origin_parts(origin):
    parsed = urlsplit(origin)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or parsed.path not in {"", "/"}
        or any(c in origin for c in "\r\n\\\x00")
    ):
        raise DestinationDenied("configuration_invalid")
    port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    if not 1 <= port <= 65535:
        raise DestinationDenied("configuration_invalid")
    return parsed.hostname, port


def resolve_allowed(origin, allowed_cidrs):
    host, port = origin_parts(origin)
    if not isinstance(allowed_cidrs, list) or not 1 <= len(allowed_cidrs) <= 64:
        raise DestinationDenied("configuration_invalid")
    networks = [ipaddress.ip_network(value, strict=True) for value in allowed_cidrs]
    resolved = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not resolved:
        raise DestinationDenied("dns_failed")
    addresses = []
    for family, socktype, protocol, _, address in resolved:
        ip = ipaddress.ip_address(address[0])
        policy_ip = getattr(ip, "ipv4_mapped", None) or ip
        if (
            policy_ip.is_unspecified
            or policy_ip.is_multicast
            or policy_ip.is_link_local
            or policy_ip.is_loopback
        ):
            raise DestinationDenied("destination_not_allowed")
        if not any(ip.version == net.version and ip in net for net in networks):
            raise DestinationDenied("destination_not_allowed")
        entry = (family, socktype, protocol, address)
        if entry not in addresses:
            addresses.append(entry)
    return addresses


def connect_allowed(origin, allowed_cidrs):
    # Connect directly to a validated numeric address: no second hostname resolution.
    addresses = resolve_allowed(origin, allowed_cidrs)
    for family, socktype, protocol, address in addresses:
        upstream = socket.socket(family, socktype, protocol)
        upstream.settimeout(5)
        try:
            upstream.connect(address)
            return upstream
        except OSError:
            upstream.close()
    raise OSError("application_unreachable")


def handler(config):
    host, port = origin_parts(config["origin"])
    authority = ("[" + host + "]" if ":" in host else host) + ":" + str(port)
    slots = threading.BoundedSemaphore(32)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_CONNECT(self):
            if self.path.lower() != authority.lower() or not slots.acquire(blocking=False):
                self.send_error(403)
                return
            upstream = None
            try:
                if self.headers.get("Content-Length") or self.headers.get("Transfer-Encoding"):
                    raise DestinationDenied("configuration_invalid")
                upstream = connect_allowed(config["origin"], config["allowed_cidrs"])
                self.send_response_only(200, "Connection Established")
                self.end_headers()
                self.wfile.flush()
                upstream.setblocking(False)
                self.connection.setblocking(False)
                deadline = time.monotonic() + 300
                while time.monotonic() < deadline:
                    ready, _, _ = select.select([self.connection, upstream], [], [], 15)
                    if not ready:
                        break
                    for source in ready:
                        data = source.recv(65536)
                        if not data:
                            return
                        destination = upstream if source is self.connection else self.connection
                        destination.settimeout(5)
                        destination.sendall(data)
                        destination.setblocking(False)
            except (OSError, ValueError):
                if upstream is None:
                    self.send_error(403)
            finally:
                if upstream:
                    upstream.close()
                slots.release()
                self.close_connection = True

        def do_GET(self):
            self.send_error(405)

    return Handler


if __name__ == "__main__":
    config = json.loads(Path("/gateway/config.json").read_text())
    if "--probe" in sys.argv:
        try:
            resolve_allowed(config["origin"], config["allowed_cidrs"])
            result = {"kind": "dns", "status": "passed", "code": "dns_ready"}
        except DestinationDenied as error:
            result = {"kind": "dns", "status": "failed", "code": str(error)}
        except (OSError, ValueError):
            result = {"kind": "dns", "status": "failed", "code": "dns_failed"}
        print(json.dumps(result))
    else:
        ThreadingHTTPServer(("0.0.0.0", 8080), handler(config)).serve_forever()
