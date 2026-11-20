import uuid

import pytest
from core.codeql_findings import complete
from core.management.commands import personal_codeql_worker as worker
from core.models import CodeQLLocation, Finding, PersonalCodeQLJob
from rest_framework.test import APIClient

from tests.integration.test_execution import job as job

pytestmark = pytest.mark.django_db


def test_personal_scope_dedup_and_report_access(job, settings, monkeypatch):
    run, _, user, viewer = job
    base = f"/api/v1/projects/{run.project_id}/codeql"
    client = APIClient()
    client.force_authenticate(user)
    payload = {"snapshot_id": str(run.snapshot_id)}
    assert client.post(base, payload, format="json").status_code == 403
    settings.CODEQL_PERSONAL_OWNER = str(user.pk)
    settings.CODEQL_PERSONAL_PROJECTS = {str(run.project_id)}
    assert client.post(base, {"snapshot_id": str(uuid.uuid4())}, format="json").status_code == 404
    queued = client.post(base, payload, format="json")
    assert queued.status_code == 201
    assert client.post(base, payload, format="json").data["id"] == queued.data["id"]
    rule = {
        "id": "py/test",
        "shortDescription": {"text": "Test finding"},
        "properties": {"security-severity": "7.5", "tags": ["external/cwe/cwe-089"]},
    }
    report = {
        "runs": [
            {
                "tool": {"driver": {}, "extensions": [{"rules": [rule]}]},
                "results": [
                    {
                        "ruleId": "py/test",
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "demo.py"},
                                    "region": {"startLine": 1},
                                }
                            }
                        ],
                    }
                ],
            }
        ]
    }
    monkeypatch.setattr(worker, "scan", lambda *args: report)
    assert worker.process(None, None)
    first = PersonalCodeQLJob.objects.get()
    assert first.findings == 1 and first.status == "completed"
    download = base + "/" + str(first.id) + "/sarif"
    assert client.get(download).json() == report
    assert client.post(base, payload, format="json").status_code == 201
    worker.process(None, None)
    assert Finding.objects.count() == 1 and CodeQLLocation.objects.count() == 2
    client.force_authenticate(viewer)
    assert not client.get(base).data["enabled"]
    assert client.post(base, payload, format="json").status_code == 403
    assert client.get(download).status_code == 403
    finding = client.get(f"/api/v1/projects/{run.project_id}/findings?scanner=codeql").data[
        "results"
    ][0]
    assert (
        finding["start_line"] == 1
        and finding["cwes"] == ["CWE-89"]
        and finding["scanners"] == ["codeql"]
    )
    assert finding["severity"] == "high"
    complete(first, report)
    assert CodeQLLocation.objects.count() == 2
