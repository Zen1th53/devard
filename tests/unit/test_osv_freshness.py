import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from core.profile import ProfileUnavailable, inventory_profile

from scanners.adapters.source_full import LOCKFILES, bundle_digest


def test_osv_current_unchanged_export_has_separate_verified_time(settings, tmp_path):
    now = datetime.now(timezone.utc)
    digests = {name: "a" * 64 for name in LOCKFILES}
    verification = {
        name: {
            "sha256": value,
            "last_modified": (now - timedelta(days=10)).isoformat(),
            "verified_at": now.isoformat(),
        }
        for name, value in digests.items()
    }
    profile = {
        "image": "registry/osv@sha256:" + "b" * 64,
        "scanner_version": "2.3.3",
        "rules_sha256": hashlib.sha256(
            Path("scanners/adapters/osv/config.yaml").read_bytes()
        ).hexdigest(),
        "platform": "linux/arm64",
        "license_reviewed": True,
        "database_sha256": bundle_digest(digests),
        "database_built_at": (now - timedelta(days=10)).isoformat(),
        "database_schema": "osv-ecosystems-zip-v2",
        "database_source": "https://osv-vulnerabilities.storage.googleapis.com/",
        "database_verification": verification,
    }
    path = tmp_path / "profile.json"
    settings.OSV_PROFILE = str(path)
    path.write_text(json.dumps(profile))
    selected = inventory_profile("osv")
    assert selected["database_built_at"] != selected["database_verified_at"]
    verification["NuGet"]["verified_at"] = (now - timedelta(days=4)).isoformat()
    path.write_text(json.dumps(profile))
    with pytest.raises(ProfileUnavailable):
        inventory_profile("osv")
    verification["NuGet"]["verified_at"] = now.isoformat()
    verification["NuGet"]["sha256"] = "c" * 64
    path.write_text(json.dumps(profile))
    with pytest.raises(ProfileUnavailable):
        inventory_profile("osv")
