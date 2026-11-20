import json
from datetime import UTC, datetime

import pytest
from core.models import Occurrence
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from integrations.advisories.refresh import install
from tests.integration.test_execution import job as job
from tests.integration.test_triage import finding as finding

pytestmark = pytest.mark.django_db


def test_scoped_finding_looks_up_observed_cve_only(finding, tmp_path, monkeypatch):
    f, _, _, viewer = finding
    endpoint = f"/api/v1/findings/{f.id}/advisories"
    client = APIClient()
    client.force_authenticate(get_user_model().objects.create_user("unrelated"))
    assert client.get(endpoint).status_code == 404
    client.force_authenticate(viewer)
    monkeypatch.setenv("APPSEC_ADVISORY_CACHE", str(tmp_path))
    assert client.get(endpoint).json()["results"] == []
    observation = Occurrence.objects.get(finding=f).observation
    job = observation.attempt.job
    job.scanner = "grype"
    job.save(update_fields=["scanner"])
    observation.location = {
        "vulnerability_id": "CVE-2024-1000",
        "aliases": ["CVE-2024-1000", "GHSA-example"],
    }
    observation.save(update_fields=["location"])
    now = datetime.now(UTC)
    feed = {
        "catalogVersion": "1",
        "dateReleased": now.isoformat(),
        "count": 1,
        "vulnerabilities": [{"cveID": "CVE-2024-1000"}],
    }
    install(tmp_path, "kev", json.dumps(feed).encode(), now)
    result = client.get(endpoint + "?cve=CVE-2024-2000").json()
    assert result["results"] == [
        {"cve": "CVE-2024-1000", "kev": True, "epss": None, "percentile": None}
    ]
    assert result["feeds"]["epss"] is None and len(result["feeds"]["kev"]["sha256"]) == 64
