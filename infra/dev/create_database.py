"""Create only the configured development database, using existing PostgreSQL."""

import os

import psycopg
from psycopg import sql

with psycopg.connect(
    dbname="postgres",
    user=os.environ.get("POSTGRES_USER", "appsec"),
    password=os.environ.get("POSTGRES_PASSWORD", "local-demo-only"),
    host=os.environ.get("POSTGRES_HOST", "127.0.0.1"),
    port=os.environ.get("POSTGRES_PORT", "5432"),
    autocommit=True,
) as connection:
    name = os.environ.get("POSTGRES_DB", "appsec")
    if not connection.execute("SELECT 1 FROM pg_database WHERE datname=%s", (name,)).fetchone():
        connection.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
