"""Run local Keycloak on loopback, using a private PostgreSQL database."""

import os
import subprocess
from pathlib import Path

import psycopg

ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)
# Local demo cluster is loopback trust-auth; no application DB credentials in argv.
with psycopg.connect(
    dbname="postgres", user="appsec", host="127.0.0.1", autocommit=True
) as connection:
    if not connection.execute(
        "SELECT 1 FROM pg_database WHERE datname='appsec_identity'"
    ).fetchone():
        connection.execute("CREATE DATABASE appsec_identity")
java = next((ROOT / ".local/identity/jdk").glob("*/Contents/Home/bin/java"))
keycloak = ROOT / ".local/identity/keycloak-26.8.2"
env = {
    **os.environ,
    "KC_DB": "postgres",
    "KC_DB_URL": "jdbc:postgresql://127.0.0.1:5432/appsec_identity",
    "KC_DB_USERNAME": "appsec",
    "KC_DB_PASSWORD": "local-demo-only",
    "JAVA_OPTS_APPEND": "-Xms128m -Xmx512m",
    "JAVA": str(java),
    "PATH": str(java.parent) + os.pathsep + os.environ["PATH"],
}
subprocess.run(
    [
        str(keycloak / "bin/kc.sh"),
        "start-dev",
        "--http-host=127.0.0.1",
        "--http-port=8180",
        "--hostname=http://127.0.0.1:8180",
        "--import-realm",
    ],
    check=True,
    env=env,
    cwd=keycloak,
)
