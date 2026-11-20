"""Trusted in-container HTTP and HTTPS passive collector and scope/RPS proxy.

Only explicit approved GET paths are fetched; no spider/forms/active scan. The
upstream proxy checks every request's exact origin/method/path and injects secrets
only there. ZAP APIs listen exclusively on scanner-container loopback.
"""

import base64
import http.client
import json
import os
import re
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Boundary:
    def __init__(self, config):
        self.origin = config["origin"]
        self.parsed = urllib.parse.urlsplit(self.origin)
        self.tls = None
        if self.parsed.scheme == "https":
            if self.origin != "https://appsec-target:8443" or config.get("mode") not in {
                "healthcheck",
                "baseline",
                "scenario",
            }:
                raise ValueError("HTTPS requires the approved TLS origin and mode")
            self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
            self.tls.load_verify_locations(cadata=config["tls_ca_pem"])
        elif self.parsed.scheme != "http":
            raise ValueError("Unsupported target transport")
        self.paths = set(config["paths"])
        self.auth = config.get("auth")
        self.delay = 1 / config["max_rps"]
        self.lock = threading.Lock()
        self.last = 0.0
        self.last_auth = 0.0
        self.failed = False
        self.health = None
        self.forwarded = 0

    def fetch(self, path, method="GET", headers=None, body=None):
        with self.lock:
            time.sleep(max(0, self.last + self.delay - time.monotonic()))
            self.last = time.monotonic()
            if self.auth and self.auth.get("expires_at", float("inf")) <= time.time():
                raise ValueError("OIDC session expired")
            clean = {
                k: v
                for k, v in (headers or {}).items()
                if k.lower() in {"accept", "content-type", "user-agent"}
            }
            if self.auth and self.auth["type"] != "form":
                name = "Authorization" if self.auth["type"] == "bearer" else "Cookie"
                clean[name] = ("Bearer " if self.auth["type"] == "bearer" else "") + self.auth[
                    "value"
                ]
            if self.tls:
                connection = http.client.HTTPSConnection(
                    self.parsed.hostname, self.parsed.port, context=self.tls, timeout=5
                )
            else:
                connection = http.client.HTTPConnection(
                    self.parsed.hostname, self.parsed.port or 80, timeout=5
                )
            try:
                started = time.monotonic()
                connection.request(method, path, headers=clean, body=body)
                response = connection.getresponse()
                body = response.read(2 * 1024 * 1024 + 1)
                if len(body) > 2 * 1024 * 1024:
                    raise ValueError("Response limit")
                return (
                    response.status,
                    response.getheaders(),
                    body,
                    round((time.monotonic() - started) * 1000, 2),
                )
            finally:
                connection.close()

    def login(self):
        if not self.auth or self.auth["type"] != "form":
            return
        if not self.tls:
            raise ValueError("Form requires TLS")
        data = urllib.parse.urlencode(
            {"username": self.auth["username"], "password": self.auth["value"]}
        )
        status, headers, _, _ = self.fetch(
            self.auth["login_path"],
            "POST",
            {"Content-Type": "application/x-www-form-urlencoded"},
            data,
        )
        if status not in {200, 204, 302, 303}:
            raise ValueError("Login failed")
        name = self.auth["cookie_name"]
        values = []
        for key, header in headers:
            if key.lower() == "set-cookie":
                jar = SimpleCookie()
                jar.load(header)
                if (
                    name in jar
                    and jar[name]["secure"]
                    and jar[name]["path"] == "/"
                    and not jar[name]["domain"]
                ):
                    values.append(jar[name].coded_value)
        if len(values) != 1 or not values[0]:
            raise ValueError("Missing secure host session")
        self.auth = {**self.auth, "type": "cookie", "value": name + "=" + values[0]}

    def identity(self, force=False):
        if not self.auth:
            return
        if not force and time.monotonic() - self.last_auth < 5:
            return
        status, _, body, _ = self.fetch(self.auth["verify_path"])
        if (
            status != 200
            or json.loads(body).get(self.auth["identity_field"]) != self.auth["expected"]
        ):
            self.failed = True
            raise ValueError("Auth expired")
        self.last_auth = time.monotonic()


def proxy_handler(boundary):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_CONNECT(self):
            self.send_error(403)

        def do_GET(self):
            self.forward()

        def do_HEAD(self):
            self.forward()

        def do_OPTIONS(self):
            self.forward()

        def forward(self):
            try:
                if self.command != "GET":
                    raise ValueError("Only approved GET requests are allowed")
                parsed = urllib.parse.urlsplit(self.path)
                if (
                    (parsed.scheme, parsed.netloc)
                    != (boundary.parsed.scheme, boundary.parsed.netloc)
                    or parsed.username
                    or parsed.password
                    or parsed.query
                    or parsed.fragment
                    or parsed.path not in boundary.paths
                ):
                    raise ValueError("Out of scope")
                boundary.identity()
                boundary.forwarded += 1
                code, headers, body, _ = boundary.fetch(
                    parsed.path, self.command, dict(self.headers)
                )
                self.send_response_only(code)
                for k, v in headers:
                    if k.lower() not in {
                        "connection",
                        "transfer-encoding",
                        "content-length",
                        "content-encoding",
                    }:
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)
            except Exception:
                boundary.failed = True
                self.send_error(403)

    return Handler


def import_tls_exchange(boundary, path, api):
    # Capture the real verified TLS response. ZAP imports the exchange locally.
    # CONNECT and replay stay disabled, including for redirect responses.
    status, headers, body, latency = boundary.fetch(path)
    content_type = next((v for k, v in headers if k.lower() == "content-type"), "")
    entry = {
        "startedDateTime": datetime.now(timezone.utc).isoformat(),
        "time": latency,
        "request": {
            "method": "GET",
            "url": boundary.origin + path,
            "httpVersion": "HTTP/1.1",
            "headers": [{"name": "Host", "value": boundary.parsed.netloc}],
            "queryString": [],
            "cookies": [],
            "headersSize": -1,
            "bodySize": 0,
        },
        "response": {
            "status": status,
            "statusText": http.client.responses.get(status, ""),
            "httpVersion": "HTTP/1.1",
            "cookies": [],
            "redirectURL": "",
            "headers": [{"name": k, "value": v} for k, v in headers],
            "content": {
                "size": len(body),
                "mimeType": content_type,
                "text": base64.b64encode(body).decode("ascii"),
                "encoding": "base64",
            },
            "headersSize": -1,
            "bodySize": len(body),
        },
        "cache": {},
        "timings": {"send": 0, "wait": latency, "receive": 0},
    }
    with tempfile.NamedTemporaryFile(mode="w", suffix=".har", dir="/tmp") as file:
        json.dump(
            {
                "log": {
                    "version": "1.2",
                    "creator": {"name": "ASOC", "version": "1"},
                    "entries": [entry],
                }
            },
            file,
        )
        file.flush()
        reply = api("exim/action/importHar", {"filePath": file.name, "sendRequests": "false"})
        if reply.get("Result") != "OK":
            raise ValueError("Passive TLS import failed")
    boundary.forwarded += 1


def main():
    config = json.loads(Path("/work/config.json").read_text())
    boundary = Boundary(config)
    boundary.login()
    boundary.identity(True)
    status, _, _, latency = boundary.fetch("/")
    boundary.health = {
        "status_code": status,
        "auth_verified": bool(boundary.auth),
        "latency_ms": latency,
    }
    if config.get("mode") == "scenario":
        steps = []
        for path in config["paths"]:
            boundary.identity()
            code, _, _, _ = boundary.fetch(path)
            steps.append({"path": path, "status": code})
        boundary.health["scenario"] = steps
    if config.get("mode") in {"healthcheck", "scenario"}:
        boundary.identity(True)
        Path("/work/report.json").write_text(json.dumps({"alerts": [], "health": boundary.health}))
        return

    proxy = ThreadingHTTPServer(("127.0.0.1", 18081), proxy_handler(boundary))
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    argv = [
        "/zap/zap.sh",
        "-daemon",
        "-host",
        "127.0.0.1",
        "-port",
        "8090",
        "-dir",
        "/tmp/zap",
        "-config",
        "api.disablekey=true",
        "-config",
        "connection.proxyChain.enabled=true",
        "-config",
        "connection.proxyChain.hostName=127.0.0.1",
        "-config",
        "connection.proxyChain.port=18081",
        "-config",
        "connection.proxyChain.skipName=",
        "-config",
        "autoupdate.checkOnStart=false",
    ]
    proc = subprocess.Popen(
        argv,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env={**os.environ, "JAVA_OPTS": "-Xmx1024m -Duser.home=/tmp"},
    )
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def api(path, args=None):
        request = urllib.request.Request(
            "http://127.0.0.1:8090/JSON/" + path + "/?" + urllib.parse.urlencode(args or {})
        )
        with direct.open(request, timeout=10) as response:
            return json.loads(response.read(8 * 1024 * 1024 + 1))

    try:
        for _ in range(80):
            try:
                api("core/view/version")
                break
            except Exception:
                if proc.poll() is not None:
                    raise ValueError("ZAP exited")
                time.sleep(0.5)
        else:
            raise ValueError("ZAP start timeout")
        api("pscan/action/enableAllScanners")
        for rule in api("pscan/view/scanners")["scanners"]:
            api(
                "pscan/action/setScannerAlertThreshold", {"id": rule["id"], "alertThreshold": "LOW"}
            )
        api("context/action/newContext", {"contextName": "AppSec"})
        api(
            "context/action/includeInContext",
            {"contextName": "AppSec", "regex": re.escape(boundary.origin) + "/.*"},
        )
        zap = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": "http://127.0.0.1:8090"}), NoRedirect()
        )
        # urllib bypasses proxy for localhost, but approved host is a container DNS
        # alias; no_proxy is removed from this trusted process environment.
        for path in config["paths"]:
            boundary.identity()
            if boundary.tls:
                import_tls_exchange(boundary, path, api)
                continue
            try:
                with zap.open(boundary.origin + path, timeout=15) as response:
                    response.read(2 * 1024 * 1024 + 1)
            except urllib.error.HTTPError as exc:
                if exc.code == 403 and boundary.failed:
                    raise ValueError("Scope/auth denied") from None
        time.sleep(1)
        for _ in range(160):
            boundary.identity()
            if int(api("pscan/view/recordsToScan")["recordsToScan"]) == 0:
                break
            time.sleep(0.5)
        else:
            raise ValueError("Passive scan timeout")
        boundary.identity(True)
        if boundary.failed or boundary.forwarded < len(config["paths"]):
            raise ValueError("Boundary or proxy failed")
        alerts = api("core/view/alerts", {"baseurl": boundary.origin, "start": 0, "count": 1001})[
            "alerts"
        ]
        if len(alerts) > 1000:
            raise ValueError("Passive alert limit exceeded")
        Path("/work/report.json").write_text(
            json.dumps({"alerts": alerts, "health": boundary.health})
        )
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        proxy.shutdown()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # No scanner stdout, HTTP bodies, secret values or capability in errors.
        raise SystemExit("DAST baseline boundary or authentication failed") from None
