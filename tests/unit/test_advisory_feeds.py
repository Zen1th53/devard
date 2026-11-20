import gzip
import json
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest

from integrations.advisories import refresh
from integrations.advisories.catalog import lookup


def kev(now, ids):
    return json.dumps(
        {
            "catalogVersion": "1",
            "dateReleased": now.isoformat(),
            "count": len(ids),
            "vulnerabilities": [{"cveID": key} for key in ids],
        }
    ).encode()


def epss(now, ids):
    rows = [f"#model_version:v1,score_date:{now.isoformat()}", "cve,epss,percentile", *ids]
    return gzip.compress(("\n".join(rows) + "\n").encode())


def test_independent_feeds_and_stale_metadata(tmp_path):
    now = datetime.now(UTC)
    stale = now - timedelta(days=9)
    ids = ["CVE-2000-1234", "CVE-2000-1235"]
    assert refresh.install(tmp_path, "kev", kev(now, ids[:1]), now) == 1
    assert refresh.install(tmp_path, "epss", epss(stale, [ids[1] + ",0.32,0.98"]), stale) == 1
    result = lookup(ids, tmp_path)
    assert result["feeds"]["kev"]["fresh"] is True
    assert result["feeds"]["epss"]["fresh"] is False
    assert result["results"] == [
        {"cve": ids[0], "kev": True, "epss": None, "percentile": None},
        {"cve": ids[1], "kev": False, "epss": 0.32, "percentile": 0.98},
    ]


def test_existing_snapshot_survives_rejected_updates(tmp_path):
    now = datetime.now(UTC)
    cve = "CVE-2000-1234"
    refresh.install(tmp_path, "kev", kev(now, [cve]), now)
    original = lookup([cve], tmp_path)
    for raw in (
        kev(now, [cve, cve]),
        kev(now, []),
        kev(now - timedelta(days=1), [cve]),
        kev(now, ["INVALID"]),
    ):
        with pytest.raises((ValueError, sqlite3.Error)):
            refresh.install(tmp_path, "kev", raw, now)
        assert lookup([cve], tmp_path) == original
    with pytest.raises(ValueError):
        refresh.install(tmp_path, "epss", epss(now, [cve + ",nan,0.8"]), now)
    assert original["feeds"]["epss"] is None


def test_refresh_fetches_separately_and_reuses_recent_snapshot(tmp_path, monkeypatch):
    now = datetime.now(UTC)
    monkeypatch.setenv("APPSEC_ADVISORY_CACHE", str(tmp_path))
    calls = []

    def download(source):
        calls.append(source)
        return kev(now, ["CVE-2000-1234"])

    monkeypatch.setattr(refresh, "download", download)
    assert refresh.refresh("kev") == 1
    assert refresh.refresh("kev") == "cached"
    assert calls == ["kev"]
