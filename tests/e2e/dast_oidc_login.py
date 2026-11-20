"""Exercise target OIDC against an ephemeral Keycloak realm and a public PKCE client."""

import json
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path

import requests

from services.dast.oidc_session import authorize

ROOT = Path(__file__).resolve().parents[2]


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def main():
    host = "http://127.0.0.1:" + str(port())
    issuer = host + "/realms/target"
    subject = str(uuid.uuid4())
    password = secrets.token_urlsafe(24)
    callback_port = port()
    realm = {
        "realm": "target",
        "enabled": True,
        "sslRequired": "none",
        "clients": [
            {
                "clientId": "fixture-ui",
                "publicClient": True,
                "standardFlowEnabled": True,
                "redirectUris": [f"http://127.0.0.1:{callback_port}/callback"],
                "attributes": {"pkce.code.challenge.method": "S256"},
            }
        ],
        "users": [
            {
                "id": subject,
                "username": "tester",
                "enabled": True,
                "firstName": "Test",
                "lastName": "User",
                "emailVerified": True,
                "email": "tester@example.invalid",
                "credentials": [{"type": "password", "temporary": False, "value": password}],
            }
        ],
    }
    with tempfile.TemporaryDirectory() as tmp:
        kc = Path(tmp) / "keycloak"
        shutil.copytree(
            ROOT / ".local/identity/keycloak-26.8.2",
            kc,
            ignore=shutil.ignore_patterns("data"),
            symlinks=True,
        )
        folder = kc / "data/import"
        folder.mkdir(parents=True)
        (folder / "target.json").write_text(json.dumps(realm))
        java = next((ROOT / ".local/identity/jdk").glob("*/Contents/Home/bin/java"))
        env = {**os.environ, "JAVA": str(java), "JAVA_OPTS_APPEND": "-Xms96m -Xmx384m"}
        proc = subprocess.Popen(
            [
                str(kc / "bin/kc.sh"),
                "start-dev",
                "--http-host=127.0.0.1",
                "--http-port=" + host.rsplit(":", 1)[1],
                "--hostname=" + host,
                "--import-realm",
            ],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            for _ in range(120):
                try:
                    if requests.get(issuer + "/.well-known/openid-configuration", timeout=1).ok:
                        break
                except requests.ConnectionError:
                    pass
                if proc.poll() is not None:
                    raise RuntimeError("Fixture issuer exited")
                time.sleep(1)
            else:
                raise RuntimeError("Fixture issuer unavailable")

            def browser(url):
                def login():
                    script = """
const { chromium } = require('@playwright/test');
(async () => {
  const {url,password} = JSON.parse(require('node:fs').readFileSync(0,'utf8'));
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage();
    await page.goto(url);
    await page.locator('#username').fill('tester');
    await page.locator('#password').fill(password);
    await page.locator('#kc-login').click();
    await page.getByText('Sign-in complete.',{exact:false}).waitFor();
  } finally { await browser.close(); }
})().catch(() => process.exit(1));
"""
                    node = next((ROOT / ".local").glob("node-v*-darwin-arm64/bin/node"))
                    subprocess.run(
                        [str(node), "-e", script],
                        input=json.dumps({"url": url, "password": password}),
                        text=True,
                        timeout=45,
                        check=True,
                        cwd=ROOT / "apps/web",
                        env={
                            **os.environ,
                            "PLAYWRIGHT_BROWSERS_PATH": str(ROOT / ".local/browsers"),
                        },
                    )

                threading.Thread(target=login, daemon=True).start()
                return True

            session = authorize(
                {"issuer": issuer, "client_id": "fixture-ui", "subject": subject},
                callback_port,
                browser,
            )
            assert session["expires_at"] > time.time()
            userinfo = requests.get(
                issuer + "/protocol/openid-connect/userinfo",
                headers={"Authorization": "Bearer " + session["value"]},
                timeout=10,
            )
            assert userinfo.json()["sub"] == subject
            print(
                json.dumps(
                    {
                        "provider": "Keycloak",
                        "pkce_login": True,
                        "expected_subject_verified": True,
                        "target_access_token_accepted": True,
                    }
                )
            )
        finally:
            proc.terminate()
            proc.wait(timeout=30)


if __name__ == "__main__":
    main()
