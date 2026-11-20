"""Local, indexed advisory data for defensive prioritisation. No scan-time network access."""

import json
import os
import re
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
SOURCES = {
    "kev": "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
    "epss": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
}


def directory():
    default = Path(__file__).resolve().parents[2] / ".local" / "advisories"
    return Path(os.environ.get("APPSEC_ADVISORY_CACHE", default))


def open_snapshot(folder, source):
    uri = (folder / (source + ".sqlite")).resolve().as_uri() + "?mode=ro&immutable=1"
    return sqlite3.connect(uri, uri=True)


def lookup(ids, folder=None):
    results = {cve: {"cve": cve, "kev": None, "epss": None, "percentile": None} for cve in ids}
    feeds = {}
    for source in SOURCES:
        try:
            with closing(open_snapshot(folder or directory(), source)) as db:
                metadata = json.loads(db.execute("SELECT metadata FROM snapshot").fetchone()[0])
                released = datetime.fromisoformat(metadata["published_at"])
                fetched = datetime.fromisoformat(metadata["fetched_at"])
                now = datetime.now(UTC)
                max_age = timedelta(days=7 if source == "kev" else 3)
                age = now - (fetched if source == "kev" else released)
                metadata["fresh"] = timedelta(0) <= age <= max_age
                rows = db.execute(
                    "SELECT cve, value, percentile FROM scores WHERE cve IN ("
                    + ",".join("?" for _ in ids)
                    + ")",
                    tuple(ids),
                ).fetchall()
                if source == "kev":
                    entries = {row[0] for row in rows}
                    for cve in ids:
                        results[cve]["kev"] = cve in entries
                else:
                    for cve, value, percentile in rows:
                        results[cve].update(epss=value, percentile=percentile)
                feeds[source] = metadata
        except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, IndexError):
            feeds[source] = None
    return {"feeds": feeds, "results": list(results.values())}
