import pytest
from core.build_profiles import for_project
from core.codeql_ci import profile_for
from core.models import Membership
from rest_framework.test import APIClient

from tests.integration.test_execution import job as job

pytestmark = pytest.mark.django_db


def test_build_profile_revision_permissions_and_job_capture(job):
    run, _, user, viewer = job
    Membership.objects.create(project=run.project, user=user, role="maintainer")
    client = APIClient()
    client.force_authenticate(user)
    url = f"/api/v1/projects/{run.project_id}/build-profile"
    value = {
        "codeql": {
            "commands": {"java": {"argv": ["sh", "gradlew", "--offline", "classes"], "cwd": "."}}
        }
    }
    payload = {"revision": 0, "reason": "Use committed Gradle wrapper", "data": value}
    assert client.put(url, payload, format="json").status_code == 200
    assert client.put(url, payload, format="json").status_code == 409
    profile = profile_for([{"path": "App.kt"}], for_project(run.project_id, "codeql"))
    assert profile["languages"] == ["java"] and profile["build"] == value["codeql"]
    assert "kotlin" in profile["toolchains"]
    client.force_authenticate(viewer)
    assert client.put(url, {**payload, "revision": 1}, format="json").status_code == 403
    client.force_authenticate(user)
    value["codeql"]["commands"]["java"]["cwd"] = "../outside"
    assert client.put(url, {**payload, "revision": 1}, format="json").status_code == 400
