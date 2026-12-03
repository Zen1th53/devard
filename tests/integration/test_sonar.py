import json

import pytest
from core import sonar
from django.contrib.auth import get_user_model
from rest_framework.test import APIClient

from tests.integration.test_execution import job as job

pytestmark = pytest.mark.django_db


@pytest.fixture
def setup(job, tmp_path, monkeypatch):
    run, _, _, viewer = job
    sha = "a" * 40
    source = {
        "kind": "gitlab",
        "commit_sha": sha,
        "instance_url": "https://gitlab.example",
        "remote_project_id": 47,
        "ref": "main",
    }
    run.snapshot.origin = source
    run.snapshot.save(update_fields=["origin"])
    cfg = tmp_path / "sonar.json"
    cfg.write_text(
        json.dumps(
            {
                "projects": {
                    str(run.project_id): {
                        "organization_id": str(run.project.organization_id),
                        "origin": "https://sonar.example",
                        "project_key": "demo",
                        "gitlab_instance_url": source["instance_url"],
                        "gitlab_project_id": 47,
                        "gitlab_ref": "main",
                        "token": "fixture-read-token",
                    }
                }
            }
        )
    )
    cfg.chmod(0o600)
    monkeypatch.setenv("APPSEC_SONAR_CONFIG", str(cfg))
    client = APIClient()
    client.force_authenticate(viewer)
    return run, client, f"/api/v1/scan-runs/{run.id}/sonar", sha, cfg


def test_exact_sha_uses_analysis_id_and_external_gate_only(setup, monkeypatch):
    run, client, url, sha, _ = setup
    calls = []

    def get(cfg, path, params, **kwargs):
        calls.append((path, params))
        if path.startswith("/api/project_analyses/"):
            return {
                "analyses": [
                    {"key": "latest", "revision": "b" * 40},
                    {"key": "exact", "revision": sha, "date": "2026-01-01T11:00:00+0000"},
                ]
            }
        return {"projectStatus": {"status": "ERROR"}}

    monkeypatch.setattr(sonar, "read_json", get)
    response = client.get(url + "?sha=" + "b" * 40 + "&project=foreign")
    assert response.status_code == 200 and response.json()["status"] == "ERROR"
    assert response.json()["analysis_id"] == "exact"
    assert calls == [
        ("/api/project_analyses/search", {"project": "demo", "ps": 100, "p": 1}),
        ("/api/qualitygates/project_status", {"analysisId": "exact"}),
    ]
    assert run.gate_evaluations.count() == 0


def test_scoped_access_binding_and_unknown_state(setup, monkeypatch):
    run, client, url, sha, cfg = setup
    calls = []

    def get(*args, **kwargs):
        calls.append(1)
        return {"analyses": [{"key": "other", "revision": "c" * 40}]}

    monkeypatch.setattr(sonar, "read_json", get)
    assert client.get(url).json() == {"state": "not_found", "commit_sha": sha}
    source = run.snapshot.origin
    for key, value in [
        ("ref", "fork"),
        ("kind", "zip"),
        ("instance_url", "https://foreign.example"),
        ("remote_project_id", 48),
    ]:
        run.snapshot.origin = {**source, key: value}
        run.snapshot.save(update_fields=["origin"])
        assert client.get(url).json() == {"state": "outside_binding"}
    assert calls == [1]
    client.force_authenticate(get_user_model().objects.create_user("outsider"))
    assert client.get(url).status_code == 404
    cfg.unlink()


def test_missing_insecure_binding_and_invalid_remote_status(setup, monkeypatch):
    run, client, url, sha, cfg = setup
    responses = iter(
        [
            {"analyses": [{"key": "a", "revision": sha, "date": "2026-01-01T11:00:00Z"}]},
            {"projectStatus": {"status": "INVALID"}},
        ]
    )
    monkeypatch.setattr(sonar, "read_json", lambda *a, **k: next(responses))
    assert client.get(url).status_code == 503
    cfg.chmod(0o644)
    assert client.get(url).status_code == 503
    cfg.unlink()
    assert client.get(url).json() == {"state": "unconfigured"}


def test_supplemental_submission_permissions_fencing_and_receipt(setup, job):
    import uuid

    from core.models import Membership

    run, viewer, url, _, cfg = setup
    _, _, operator, _ = job
    config = json.loads(cfg.read_text())
    config["projects"][str(run.project_id)]["submission"] = {
        "server_ref": "pinned",
        "image": "sonarsource/sonar-scanner-cli@sha256:" + "1" * 64,
    }
    cfg.write_text(json.dumps(config))
    url += "/submissions"
    key = str(uuid.uuid4())
    assert viewer.post(url, {}, format="json", HTTP_IDEMPOTENCY_KEY=key).status_code == 403
    Membership.objects.create(project=run.project, user=operator, role="maintainer")
    user = APIClient()
    user.force_authenticate(operator)

    def submit(key):
        return user.post(url, {}, format="json", HTTP_IDEMPOTENCY_KEY=key)

    registered = user.post(
        f"/api/v1/projects/{run.project_id}/runners",
        {"name": "sonar", "scanners": ["sonar"]},
        format="json",
    )
    assert registered.status_code == 201
    runner = APIClient()
    runner.credentials(HTTP_AUTHORIZATION="Bearer " + registered.json()["token"])
    first = submit(key)
    assert first.status_code == 201
    assert submit(key).json() == first.json()
    assert submit(str(uuid.uuid4())).status_code == 409
    base = "/api/v1/internal/sonar/"
    lease = runner.post(base + "lease", {}, format="json").json()
    path = base + lease["id"] + "/"
    headers = {"HTTP_X_SONAR_LEASE": lease["lease"]}
    assert runner.get(path + "input").status_code in (401, 403)
    assert runner.get(path + "state", **headers).json() == {"status": "running"}
    assert user.post(url + "/" + lease["id"] + "/cancel", {}, format="json").status_code == 200
    assert runner.get(path + "input", **headers).status_code in (401, 403)
    assert submit(str(uuid.uuid4())).status_code == 201
    lease = runner.post(base + "lease", {}, format="json").json()
    got = runner.post(
        base + lease["id"] + "/complete",
        {"status": "submitted", "ce_task_id": "receipt"},
        format="json",
        HTTP_X_SONAR_LEASE=lease["lease"],
    )
    assert got.status_code == 200 and got.json()["ce_task_id"] == "receipt"
    assert run.gate_evaluations.count() == 0


def test_ci_waits_for_own_sonar_task_and_exact_revision(setup, monkeypatch):
    from core import sonar_ci
    from core.tracker_models import SonarSubmission

    run, _, _, sha, cfg = setup
    run.snapshot.manifest = [{"path": "src/app.ts", "bytes": 12}]
    run.snapshot.save(update_fields=["manifest"])
    config = json.loads(cfg.read_text())
    config["projects"][str(run.project_id)]["submission"] = {
        "server_ref": "pinned",
        "image": "sonarsource/sonar-scanner-cli@sha256:" + "1" * 64,
    }
    cfg.write_text(json.dumps(config))
    sonar_ci.schedule(run)
    sonar_ci.schedule(run)
    job = SonarSubmission.objects.get(run=run)
    assert not sonar_ci.poll(run)
    assert sonar_ci.decision(sonar_ci.capture(run))[0] == "pending"
    job.ce_task_id = "receipt"
    job.status = "submitted"
    job.save()
    task = {"id": "receipt", "type": "REPORT", "componentKey": "demo", "status": "IN_PROGRESS"}
    monkeypatch.setattr(sonar_ci, "read_json", lambda *a: {"task": task})
    assert not sonar_ci.poll(run)
    task.update(status="SUCCESS", analysisId="this-analysis")

    def remote(config, path, params, **kwargs):
        if path.endswith("/search"):
            return {
                "analyses": [
                    {"key": "previous-analysis", "revision": sha, "date": "2026-01-01T10:00:00Z"},
                    {"key": "this-analysis", "revision": sha, "date": "2026-01-01T11:00:00Z"},
                ]
            }
        assert params == {"analysisId": "this-analysis"}
        return {"projectStatus": {"status": "ERROR"}}

    monkeypatch.setattr(sonar, "read_json", remote)
    assert sonar_ci.poll(run)
    evidence = sonar_ci.capture(run)
    assert evidence["ce_task_id"] == "receipt" and evidence["commit_sha"] == sha
    assert sonar_ci.decision(evidence) == ("fail", "sonar_quality_gate_failed")
    assert sonar_ci.decision({**evidence, "status": "NONE"})[0] == "error"
    assert sonar_ci.decision({**evidence, "status": "OK"})[0] == "pass"
    assert sonar_ci.poll(run) and sonar_ci.capture(run) == evidence


@pytest.mark.parametrize(
    ("context", "name", "ref"),
    [
        ({"ref_type": "tag"}, "main", "refs/tags/main"),
        ({"source": "merge_request_event", "mr_iid": 41}, "feature", "refs/merge-requests/41/head"),
    ],
)
def test_alternate_ci_refs_route_to_isolated_sonar_projects(setup, context, name, ref):
    from core import sonar_ci, sonar_execution

    run, _, _, _, cfg = setup
    run.snapshot.origin = {**run.snapshot.origin, "ref": name}
    run.snapshot.save()
    config = json.loads(cfg.read_text())
    binding = config["projects"][str(run.project_id)]
    binding.update(
        submission={
            "server_ref": "pinned",
            "image": "sonarsource/sonar-scanner-cli@sha256:" + "1" * 64,
        },
        ci_ref_projects={ref: "isolated"},
    )
    cfg.write_text(json.dumps(config))
    assert sonar_execution.options(run, ref)["project_key"] == "isolated"
    sonar_ci.schedule(run, context)
    assert sonar_ci.capture(run) == {"state": "pending", "ci_ref": ref}
    binding["ci_ref_projects"][ref] = binding["project_key"]
    cfg.write_text(json.dumps(config))
    assert sonar_execution.options(run, ref) is None


def test_dotnet_operator_pinned_native_image_selected_for_ui_and_ci(setup):
    from core import sonar_execution

    run, _, _, _, cfg = setup
    run.snapshot.manifest = [
        {"path": "Fixture.csproj", "bytes": 100},
        {"path": "Program.cs", "bytes": 50},
    ]
    run.snapshot.save(update_fields=["manifest"])
    config = json.loads(cfg.read_text())
    binding = config["projects"][str(run.project_id)]
    binding["submission"] = {
        "server_ref": "pinned",
        "image": "sonarsource/sonar-scanner-cli@sha256:" + "1" * 64,
        "dotnet_image": "sha256:" + "2" * 64,
    }
    cfg.write_text(json.dumps(config))
    profile = sonar_execution.options(run)
    assert profile["profile"] == "dotnet-build-v1"
    assert profile["image"] == "sha256:" + "2" * 64
    binding["ci_ref_projects"] = {"refs/heads/dotnet-proof": "dotnet-ci-isolated"}
    cfg.write_text(json.dumps(config))
    ci = sonar_execution.options(run, "refs/heads/dotnet-proof")
    assert ci["profile"] == "dotnet-build-v1" and ci["image"] == profile["image"]
    binding["submission"]["dotnet_image"] = "asoc/sonar-dotnet:latest"
    cfg.write_text(json.dumps(config))
    assert sonar_execution.options(run) is None


def test_managed_starter_binding_uses_snapshot_and_preserves_exact_sha(setup, monkeypatch):
    from core import sonar_execution

    run, client, url, sha, path = setup
    document = json.loads(path.read_text())
    binding = document["projects"][str(run.project_id)]
    binding.update(
        managed_starter=True, gitlab_project_id=0, gitlab_ref="main", gitlab_instance_url=""
    )
    path.write_text(json.dumps(document))
    effective = sonar_execution.effective_binding(run)
    assert effective["gitlab_project_id"] == 47
    assert effective["gitlab_ref"] == "main"
    assert sonar_execution.effective_binding(run, "refs/heads/feature/security") is None

    def read(config, endpoint, params, **kwargs):
        if endpoint.startswith("/api/project_analyses/"):
            return {"analyses": [{"key": "unrelated", "revision": "b" * 40}]}
        pytest.fail("Unrelated analysis must not be read")

    monkeypatch.setattr(sonar, "read_json", read)
    assert client.get(url).json() == {"state": "not_found", "commit_sha": sha}
    run.snapshot.origin = {"kind": "zip"}
    run.snapshot.save(update_fields=["origin"])
    assert sonar_execution.effective_binding(run) is None
