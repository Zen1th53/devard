import hashlib
import json
from unittest.mock import patch

import pytest
from core.models import ScanRun
from core.services import Conflict, create_run
from rest_framework.exceptions import ValidationError
from rest_framework.test import APIClient

from tests.integration.test_execution import job as job

pytestmark = pytest.mark.django_db


def test_manual_subset_capture_and_idempotency(job):
    original, _, actor, _ = job
    run, created = create_run(
        actor, original.project_id, original.snapshot_id, "subset", ["semgrep"], ["tests/*"]
    )
    assert created and run.profile["analysis_scope"] == "preliminary"
    assert run.profile["preliminary"] is True
    assert run.profile["selected_scanners"] == ["semgrep"]
    assert list(run.jobs.values_list("scanner", flat=True)) == ["semgrep"]
    assert run.jobs.get().profile["excluded_paths"] == ["tests/*"]
    assert (
        create_run(
            actor, original.project_id, original.snapshot_id, "subset", ["semgrep"], ["tests/*"]
        )[1]
        is False
    )
    with pytest.raises(Conflict):
        create_run(actor, original.project_id, original.snapshot_id, "subset", ["semgrep"], [])
    legacy = hashlib.sha256(
        json.dumps({"snapshot_id": str(original.snapshot_id)}, sort_keys=True).encode()
    ).hexdigest()
    assert original.request_sha256 == legacy


def test_subset_dependency_and_unavailable_engine(job):
    original, _, actor, _ = job
    with patch("core.services.inventory_profile", side_effect=lambda s: {"id": s}):
        run, _ = create_run(
            actor, original.project_id, original.snapshot_id, "grype-only", ["grype"]
        )
    assert run.profile["selected_scanners"] == ["grype", "syft"]
    assert run.jobs.count() == 2
    assert run.jobs.get(scanner="grype").depends_on_id == run.jobs.get(scanner="syft").id
    with pytest.raises(ValidationError):
        create_run(actor, original.project_id, original.snapshot_id, "missing", ["gitleaks"])


def test_gitlab_cannot_request_manual_scope(job):
    original, _, actor, _ = job
    original.snapshot.origin = {"kind": "gitlab", "commit_sha": "a" * 40}
    original.snapshot.save(update_fields=["origin"])
    before = ScanRun.objects.count()
    with pytest.raises(ValidationError):
        create_run(actor, original.project_id, original.snapshot_id, "gitlab-subset", ["semgrep"])
    assert ScanRun.objects.count() == before


@pytest.mark.parametrize(
    "options",
    [
        {"selected_scanners": []},
        {"selected_scanners": ["sonar"]},
        {"excluded_paths": ["../source"]},
        {"excluded_paths": ["/input"]},
        {"excluded_paths": ["C:\\source"]},
        {"excluded_paths": ["a\x00b"]},
        {"excluded_paths": ["a" * 201]},
        {"excluded_paths": ["x"] * 21},
        {"selected_scanners": ["semgrep", "semgrep"]},
        {"extra": True},
        {"semgrep_rules": ["remote-config"]},
        {"semgrep_rules": []},
        {"semgrep_rules": ["appsec.python.eval"] * 2},
    ],
)
def test_invalid_options_api_rejected_without_creation(job, options):
    original, _, actor, _ = job
    client = APIClient()
    client.force_authenticate(actor)
    before = ScanRun.objects.count()
    response = client.post(
        f"/api/v1/projects/{original.project_id}/scan-runs",
        {"snapshot_id": str(original.snapshot_id), **options},
        format="json",
        HTTP_IDEMPOTENCY_KEY="invalid",
    )
    assert response.status_code == 400
    assert ScanRun.objects.count() == before


def test_enabled_trivy_without_inventory_fails_closed(job, settings):
    original, _, actor, _ = job
    settings.TRIVY_PROFILE = "enabled"
    settings.TRIVY_PROJECT_IDS = {str(original.project_id)}
    with (
        patch("core.services.inventory_profile", return_value=None),
        pytest.raises(ValidationError),
    ):
        create_run(actor, original.project_id, original.snapshot_id, "no-syft")


def test_selected_rules_bound_to_run_and_job(job):
    original, _, actor, _ = job
    options = dict(selected_scanners=["semgrep"], semgrep_rules=["appsec.python.shell"])
    run, created = create_run(actor, original.project_id, original.snapshot_id, "rules", **options)
    assert created and run.profile["preliminary"]
    assert run.jobs.get().profile["semgrep_rules"] == ["appsec.python.shell"]
    assert run.profile["rule_count"] == 1
    with pytest.raises(Conflict):
        create_run(
            actor,
            original.project_id,
            original.snapshot_id,
            "rules",
            ["semgrep"],
            [],
            ["appsec.python.eval"],
        )


@pytest.mark.parametrize("origin", [{"kind": "zip"}, {"kind": "gitlab", "commit_sha": "a" * 40}])
def test_source_checks_require_project_activation_and_separate_preliminary_jobs(job, settings, origin):
    original, _, actor, _ = job
    original.snapshot.origin = origin
    original.snapshot.save(update_fields=["origin"])
    engines = ["osv", "checkov"]
    args = (actor, original.project_id, original.snapshot_id, "source-checks", engines)
    with pytest.raises(ValidationError):
        create_run(*args)
    settings.SOURCE_CHECK_PROJECT_IDS = {str(original.project_id)}
    with patch("core.services.inventory_profile", side_effect=lambda name: {"id": name}):
        run, created = create_run(*args)
        replay, again = create_run(*args)
    assert created and not again and run.id == replay.id
    assert run.profile["preliminary"] and run.snapshot_id == original.snapshot_id
    assert set(run.jobs.values_list("scanner", flat=True)) == set(engines)


def test_full_ci_freezes_applicable_source_checks(job, settings):
    from core.gates import BASELINE, capture, verdict
    from django.utils import timezone

    original, _, actor, _ = job
    snapshot = original.snapshot
    snapshot.origin = {"kind": "gitlab", "commit_sha": "a" * 40}
    snapshot.manifest.append({"path": "requirements.txt", "bytes": 8})
    snapshot.save(update_fields=["origin", "manifest"])
    settings.SOURCE_CHECK_PROJECT_IDS = {str(original.project_id)}
    args = (actor, original.project_id, snapshot.id, "ci-full")
    with patch("core.services.inventory_profile", side_effect=lambda name: {"id": name}):
        run, created = create_run(*args, ci=True)
        again, duplicate = create_run(*args, ci=True)
    assert created and not duplicate and run.id == again.id
    assert run.profile["ci_required_scanners"] == ["osv"]
    assert run.profile["ci_not_applicable"] == ["checkov"]
    assert run.jobs.get(scanner="osv").profile["parser_version"] == "osv-ci-v1"
    assert not run.jobs.filter(scanner="checkov").exists()
    inputs = capture(run, timezone.now())
    inputs["jobs"] = [j for j in inputs["jobs"] if j["scanner"] != "osv"]
    assert any(r["code"] == "missing_scanner" and r["scanner"] == "osv"
               for r in verdict(inputs, BASELINE)[1])
    with patch("core.services.inventory_profile", return_value=None), pytest.raises(ValidationError):
        create_run(*args[:-1], "ci-unavailable", ci=True)
    assert not ScanRun.objects.filter(idempotency_key="ci-unavailable").exists()


@pytest.mark.parametrize("mode", ["uuid", "all-private"])
def test_codeql_ci_records_unsupported_snapshot_as_not_applicable(job, settings, mode):
    original, _, actor, _ = job
    snapshot = original.snapshot
    snapshot.origin = {"kind": "gitlab", "commit_sha": "c" * 40, "visibility": "private"}
    snapshot.manifest = [{"path": "README.txt", "bytes": 11}]
    snapshot.save(update_fields=["origin", "manifest"])
    settings.CODEQL_CI_PROJECTS = {mode if mode == "all-private" else str(original.project_id)}
    run, _ = create_run(actor, original.project_id, snapshot.id, "ci-go", ci=True)
    assert run.profile["ci_not_applicable"] == ["codeql"]
    assert not run.jobs.filter(scanner="codeql").exists()


def test_private_ci_schedules_every_applicable_codeql_language(job, settings):
    original, _, actor, _ = job
    snapshot = original.snapshot
    snapshot.origin = {"kind": "gitlab", "commit_sha": "d" * 40, "visibility": "private"}
    paths = [
        ".github/workflows/ci.yml", "process.cpp", "App.cs", "worker.go", "App.java",
        "web.tsx", "server.py", "render.erb",
    ]
    snapshot.manifest = [{"path": path, "bytes": 12} for path in paths]
    snapshot.save(update_fields=["origin", "manifest"])
    settings.CODEQL_CI_PROJECTS = {"all-private"}
    run, _ = create_run(actor, original.project_id, snapshot.id, "ci-polyglot", ci=True)
    codeql = run.jobs.get(scanner="codeql")
    assert codeql.required
    assert codeql.profile["languages"] == [
        "actions", "cpp", "csharp", "go", "java", "javascript", "python", "ruby",
    ]
