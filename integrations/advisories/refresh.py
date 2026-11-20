"""Refresh approved public bulk feeds out of band: python -m integrations.advisories.refresh."""

import argparse
import csv
import fcntl
import gzip
import hashlib
import io
import json
import os
import sqlite3
import tempfile
import time
from contextlib import closing
from datetime import UTC, datetime, timedelta
from urllib.parse import urljoin, urlsplit

import requests

from .catalog import CVE, SOURCES, directory, open_snapshot


def download(source):
    url = SOURCES[source]
    origin = urlsplit(url).netloc
    deadline = time.monotonic() + 90
    with requests.Session() as session:
        session.trust_env = False
        for _ in range(4):
            with session.get(url, timeout=(5, 15), stream=True, allow_redirects=False) as response:
                if response.is_redirect:
                    url = urljoin(url, response.headers["Location"])
                    parts = urlsplit(url)
                    if parts.scheme != "https" or parts.netloc != origin:
                        raise ValueError("Unexpected feed redirect")
                    continue
                response.raise_for_status()
                body = bytearray()
                for chunk in response.iter_content(65536):
                    body.extend(chunk)
                    if len(body) > 32 * 1024**2 or time.monotonic() > deadline:
                        raise ValueError("Feed transfer limit exceeded")
                return bytes(body)
    raise ValueError("Feed redirect limit exceeded")


def records(source, raw):
    if source == "kev":
        data = json.loads(raw)
        entries = data["vulnerabilities"]
        if type(data["count"]) is not int or data["count"] != len(entries):
            raise ValueError("KEV count mismatch")
        return (
            data["catalogVersion"],
            data["dateReleased"],
            ((row["cveID"], None, None) for row in entries),
        )
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        decoded = stream.read(48 * 1024**2 + 1)
    if len(decoded) > 48 * 1024**2:
        raise ValueError("EPSS uncompressed feed limit exceeded")
    text = io.StringIO(decoded.decode("ascii"))
    version, date = text.readline().strip().split(",")
    if not version.startswith("#model_version:") or not date.startswith("score_date:"):
        raise ValueError("Missing EPSS model metadata")
    table = csv.DictReader(text)
    if table.fieldnames != ["cve", "epss", "percentile"]:
        raise ValueError("Unexpected EPSS columns")

    def scores():
        for row in table:
            value, percentile = float(row["epss"]), float(row["percentile"])
            if not (0 <= value <= 1 and 0 <= percentile <= 1):
                raise ValueError("Invalid EPSS score")
            yield row["cve"], value, percentile

    return version.split(":", 1)[1], date.split(":", 1)[1], scores()


def install(folder, source, raw, fetched):
    version, timestamp, rows = records(source, raw)
    published = datetime.fromisoformat(timestamp)
    if published.utcoffset() is None or published > fetched + timedelta(hours=1):
        raise ValueError("Invalid feed timestamp")
    if not isinstance(version, str) or not 1 <= len(version) <= 80 or not version.isprintable():
        raise ValueError("Invalid feed version")
    destination = folder / (source + ".sqlite")
    if destination.exists():
        with closing(open_snapshot(folder, source)) as previous:
            metadata = json.loads(previous.execute("SELECT metadata FROM snapshot").fetchone()[0])
            if published < datetime.fromisoformat(metadata["published_at"]):
                raise ValueError("Refusing older feed")
    temp_file, name = tempfile.mkstemp(dir=folder)
    os.close(temp_file)
    try:
        with closing(sqlite3.connect(name)) as db:
            db.execute(
                "CREATE TABLE scores (cve TEXT PRIMARY KEY, value REAL, percentile REAL) WITHOUT ROWID"
            )
            db.execute("CREATE TABLE snapshot (metadata TEXT NOT NULL)")

            def validated():
                for n, row in enumerate(rows):
                    if n >= 1000000 or not CVE.fullmatch(row[0]):
                        raise ValueError("Invalid CVE or feed size")
                    yield row

            db.executemany("INSERT INTO scores VALUES (?, ?, ?)", validated())
            count = db.execute("SELECT count(*) FROM scores").fetchone()[0]
            if count == 0:
                raise ValueError("Refusing empty feed")
            metadata = {
                "source_url": SOURCES[source],
                "version": version,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "fetched_at": fetched.isoformat(),
                "published_at": published.isoformat(),
                "count": count,
                "usage": "CISA KEV · CC0"
                if source == "kev"
                else "FIRST EPSS · FIRST Services Terms of Use",
            }
            db.execute("INSERT INTO snapshot VALUES (?)", (json.dumps(metadata),))
            db.commit()
        os.replace(name, destination)
        return count
    finally:
        if os.path.exists(name):
            os.unlink(name)


def refresh(source):
    folder = directory()
    folder.mkdir(parents=True, mode=0o700, exist_ok=True)
    with (folder / (source + ".lock")).open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        now = datetime.now(UTC)
        if (folder / (source + ".sqlite")).is_file():
            with closing(open_snapshot(folder, source)) as previous:
                metadata = json.loads(
                    previous.execute("SELECT metadata FROM snapshot").fetchone()[0]
                )
                if (
                    timedelta(0)
                    <= now - datetime.fromisoformat(metadata["fetched_at"])
                    < timedelta(hours=6)
                ):
                    return "cached"
        return install(folder, source, download(source), now)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sources", choices=list(SOURCES), nargs="+")
    failures = []
    for source in parser.parse_args().sources:
        try:
            print(source, refresh(source))
        except (
            ValueError,
            KeyError,
            TypeError,
            OSError,
            sqlite3.Error,
            requests.RequestException,
        ) as exc:
            failures.append(source)
            print(source, type(exc).__name__, str(exc)[:180])
    raise SystemExit(int(bool(failures)))
