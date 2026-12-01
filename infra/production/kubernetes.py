"""Kubernetes bootstrap using the same private configuration as native Compose."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

from infra.production.configure import configure


def bootstrap(state, config):
    namespace = os.environ.get("POD_NAMESPACE", "devard")
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", namespace):
        raise ValueError("Invalid Kubernetes namespace")
    expected = os.environ.get("EXPECTED_DOMAIN", config["domain"])
    if config["domain"] != expected:
        raise ValueError("Bootstrap domain does not match Helm values")
    state = Path(state)
    marker = state / "kubernetes-ready"
    if not marker.exists():
        if (state / "runtime/runtime.json").exists():
            raise ValueError("Incomplete bootstrap; inspect persistent state before recovery")
        configure(state, config)
        # Kubernetes Service names are namespace-local and stable.
        runtime = state / "runtime/runtime.json"
        value = json.loads(runtime.read_text())
        host = "objects." + namespace + ".svc"
        value["APPSEC_S3_ENDPOINT"] = "https://" + host + ":8333"
        extension = state / "ca/objects.ext"
        extension.write_text(
            "subjectAltName=DNS:objects,DNS:objects.internal,DNS:"
            + host
            + "\nextendedKeyUsage=serverAuth\n"
        )
        subprocess.run(
            [
                "openssl",
                "x509",
                "-req",
                "-in",
                str(state / "ca/objects.csr"),
                "-CA",
                str(state / "ca/ca.crt"),
                "-CAkey",
                str(state / "ca/ca.key"),
                "-CAcreateserial",
                "-out",
                str(state / "objects/tls.crt"),
                "-days",
                "365",
                "-extfile",
                str(extension),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        runtime.write_text(json.dumps(value, indent=2) + "\n")
        # Only the TLS-terminating ingress can reach this HTTP listener.
        (state / "web.Caddyfile").write_text(
            ":8080 {\n encode zstd gzip\n"
            " header {\n X-Content-Type-Options nosniff\n X-Frame-Options DENY\n"
            " Referrer-Policy same-origin\n -Server\n }\n"
            " handle /api/* {\n reverse_proxy api:8000 {\n"
            " header_up X-Forwarded-Proto https\n }\n }\n"
            " handle /health/* {\n reverse_proxy api:8000 {\n"
            " header_up X-Forwarded-Proto https\n }\n }\n"
            " handle {\n root * /srv/devard\n try_files {path} /index.html\n"
            " file_server\n }\n}\n"
        )
        marker.write_text(config["domain"] + "\n")
        marker.chmod(0o644)
        state.chmod(0o755)
    elif marker.read_text().strip() != config["domain"]:
        raise ValueError("Domain changes require an explicit runtime migration")
    for path, uid in [("/postgres", 999), ("/seaweed", 10001), ("/metrics", 10001)]:
        os.chown(path, uid, uid)
    print("Persistent configuration verified; bootstrap credentials remain on the state volume")


if __name__ == "__main__":
    bootstrap(Path(sys.argv[1]), json.loads(Path(sys.argv[2]).read_text()))
