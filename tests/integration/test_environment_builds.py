import copy
import hashlib

import pytest
from core import dast, dast_gates
from core.environment_models import Environment
from core.models import Membership, Project, SourceSnapshot
from django.utils import timezone
from rest_framework.test import APIClient

from services.dast.source_build import digest
from tests.integration.test_dast import target as target
from tests.integration.test_environments import approve, check_body
from tests.integration.test_environments import setup as setup
from tests.integration.test_execution import job as job

pytestmark = pytest.mark.django_db(transaction=True)


def source_environment(s, **overrides):
    template = copy.deepcopy(s["template"])
    template["configuration"]["allowed_images"] = []
    template["configuration"]["build_profiles"] = [
        {
            "id": "python-offline",
            "name": "Reviewed offline Python",
            "stack": "python",
            "base_image": "sha256:" + "b" * 64,
            "start_argv": ["python3", "demo.py"],
        }
    ]
    created = s["owner"].post(s["ep"] + "/templates", template, format="json")
    assert created.status_code == 201, created.data
    payload = {
        **s["payload"],
        "template_id": created.data["id"],
        "application": {
            "source_snapshot_id": str(s["run"].snapshot_id),
            "build_profile": "python-offline",
            "port": 8080,
        },
        **overrides,
    }
    response = s["owner"].post(s["ep"], payload, format="json")
    return response, payload


def test_source_archive_capability_and_bound_build_evidence(setup):
    s = setup
    created, payload = source_environment(s)
    assert created.status_code == 201, created.data
    s = {**s, "id": created.data["id"]}
    queued = s["owner"].post(
        s["ep"] + "/" + s["id"] + "/operations", {"kind": "provision"}, format="json"
    )
    assert queued.status_code == 201
    assert (
        s["worker"]
        .post(
            "/api/v1/internal/environments/lease",
            {"capabilities": ["env_onboarding_v1", "environment_gateway_v1"]},
            format="json",
        )
        .status_code
        == 204
    )
    result = s["worker"].post(
        "/api/v1/internal/environments/lease",
        {"capabilities": ["env_onboarding_v1", "source_build_v1"]},
        format="json",
    )
    assert result.status_code == 200, result.data
    lease = result.data
    worker = APIClient()
    worker.credentials(HTTP_AUTHORIZATION="Bearer " + lease["capability"])
    source_url = "/api/v1/internal/environments/" + lease["source"]["input_path"]
    downloaded = worker.get(source_url)
    assert downloaded.status_code == 200
    archive = b"".join(downloaded.streaming_content)
    assert hashlib.sha256(archive).hexdigest() == s["run"].snapshot.archive_sha256
    assert APIClient().get(source_url).status_code in [401, 403]
    expected = {
        "status": "built",
        "snapshot_id": str(s["run"].snapshot_id),
        "archive_sha256": s["run"].snapshot.archive_sha256,
        "repository": "",
        "commit_sha": "",
        "profile_id": "python-offline",
        "profile_sha256": digest(lease["build_profile"]),
        "stack": "python",
        "image_id": "sha256:" + "e" * 64,
        "dockerfile_sha256": "f" * 64,
    }
    body = {**check_body(s), "build_evidence": expected}
    endpoint = "/api/v1/internal/environments/operations/" + lease["operation_id"] + "/complete"
    wrong = copy.deepcopy(body)
    wrong["build_evidence"]["archive_sha256"] = "0" * 64
    assert worker.post(endpoint, wrong, format="json").status_code == 400
    wrong = copy.deepcopy(body)
    wrong["build_evidence"]["profile_sha256"] = "0" * 64
    assert worker.post(endpoint, wrong, format="json").status_code == 400
    result = worker.post(endpoint, body, format="json")
    assert result.status_code == 200, result.data
    assert worker.get(source_url).status_code == 403
    env = Environment.objects.get(target_id=s["id"])
    assert env.build_evidence == expected
    assert dast.binding(env.target)["application_image"] == expected["image_id"]
    assert "deployment" not in dast.binding(env.target)
    detail = s["owner"].get(s["ep"] + "/" + s["id"]).data
    assert detail["build_evidence"]["snapshot_id"] == str(s["run"].snapshot_id)


def test_build_profile_snapshot_scope_and_ci_require_known_git_origin(setup):
    s = setup
    created, payload = source_environment(s, ci_enabled=True)
    assert created.status_code == 400
    created, payload = source_environment(s)
    assert created.status_code == 201
    other = Project.objects.create(organization=s["run"].project.organization, name="Other")
    snapshot = SourceSnapshot.objects.create(
        project=other,
        archive_sha256="c" * 64,
        object_key="not-readable",
        manifest={},
        uploaded_by=s["user"],
    )
    payload["application"]["source_snapshot_id"] = str(snapshot.id)
    assert s["owner"].post(s["ep"], payload, format="json").status_code == 400
    payload["application"]["source_snapshot_id"] = str(s["run"].snapshot_id)
    payload["application"]["image"] = "sha256:" + "a" * 64
    assert s["owner"].post(s["ep"], payload, format="json").status_code == 400
    snapshots = s["owner"].get(s["ep"] + "/catalog").data["snapshots"]
    assert str(snapshot.id) not in {row["id"] for row in snapshots}


def test_local_approval_policy_is_respected_by_gate_and_revocation(setup):
    s = setup
    # All-access admins may also have Approver; this must not bypass policy disabling.
    Membership.objects.create(project=s["run"].project, user=s["user"], role="security_approver")
    approve(s)
    assert (
        s["owner"]
        .put(
            s["ep"] + "/settings",
            {"simplified_local_approval": True, "reason": "Explicit prototype policy"},
            format="json",
        )
        .status_code
        == 200
    )
    assert (
        s["owner"]
        .post(s["ep"] + "/" + s["id"] + "/submit", {"revision": 1}, format="json")
        .status_code
        == 200
    )
    assert (
        s["owner"]
        .post(
            s["ep"] + "/" + s["id"] + "/approve",
            {"revision": 1, "reason": "Local administrator review"},
            format="json",
        )
        .status_code
        == 200
    )
    env = Environment.objects.get(target_id=s["id"])
    captured = dast_gates.capture(env.target, timezone.now())
    assert captured["target"]["approval_valid"] and captured["target"]["self_approval_permitted"]
    s["owner"].put(
        s["ep"] + "/settings",
        {"simplified_local_approval": False, "reason": "Restore independent review"},
        format="json",
    )
    assert not dast.ready(env.target)
    assert s["owner"].get(s["ep"] + "/" + s["id"]).data["state"] == "pending"
