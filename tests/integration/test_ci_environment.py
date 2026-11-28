import json
from datetime import timedelta

import pytest
from core import ci_environment as ci
from core.models import RepositoryConnection, ScanRun
from django.db import transaction
from django.utils import timezone

from tests.integration.test_dast_gates import complete as complete
from tests.integration.test_dast_gates import job as job
from tests.integration.test_dast_gates import target as target

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.mark.parametrize("mode", ["baseline", "active"])
def test_environment_sequence_and_commit_bound_evidence(complete, mode):
    target, _, _, settings, runner = complete
    run = ScanRun.objects.get(project=target.project)
    url, sha = "https://gitlab.example/team/app", "a" * 40
    RepositoryConnection.objects.create(
        project=run.project,
        web_url=url,
        remote_project_id=10,
        allowed_refs=["main"],
        verified_at=timezone.now(),
    )
    run.snapshot.origin = {
        "kind": "gitlab",
        "web_url": url,
        "remote_project_id": 10,
        "commit_sha": sha,
    }
    run.snapshot.save(update_fields=["origin"])
    config = json.loads(settings.DAST_CONFIG_PATH.read_text())
    binding = config["networks"][target.network_ref]
    deployment = {"repository": url, "commit_sha": sha, "image_id": "sha256:" + "1" * 64}
    binding.update(ci_baseline=True, deployment=deployment)
    if mode == "active":
        binding.update(
            allowed_modes=["active"], ci_scan_mode="active", ci_scanners=["nuclei", "zap", "nikto"]
        )
        for scanner in ["nuclei", "zap"]:
            binding["scanners"][scanner]["active"] = dict(binding["scanners"][scanner])
        binding["scanners"]["nikto"] = dict(binding["scanners"]["zap"]["active"])
        runner.scanners = ["nuclei", "zap", "nikto"]
        runner.save()
    settings.DAST_CONFIG_PATH.write_text(json.dumps(config))
    ci.schedule(run)
    for scanner in ["nuclei", "zap", "nikto"] if mode == "active" else ["nuclei", "zap"]:
        with transaction.atomic():
            assert not ci.poll(run)
            assert not ci.poll(run)
        row = target.dastrun_set.get(idempotency_key=ci.job_key(run, scanner))
        assert row.profile["deployment"] == deployment
        assert row.profile["mode"] == mode
        row.status = "completed"
        row.coverage = "complete"
        row.finished_at = timezone.now()
        row.runner = runner
        row.runner_revision = runner.revision
        row.deadline = timezone.now() + timedelta(minutes=1)
        row.report_sha256 = "a" * 64
        row.finalize_sha256 = "b" * 64
        row.health = {
            "status_code": 200,
            "auth_verified": True,
            "deployment": {**deployment, "container_id": "e" * 64},
        }
        row.save()
    with transaction.atomic():
        assert ci.poll(run)
    [ev] = ci.capture(run, timezone.now())
    assert ci.decision(ev)[0] == "pass"
    assert ci.live_validity(run, [ev])
    ev["inputs"]["runs"][0]["health"]["deployment"]["commit_sha"] = "b" * 40
    assert ci.decision(ev)[:2] == ("error", "ci_deployment_not_verified")
    # Old runs and a success on another deployment cannot satisfy this CI gate.
    del binding["deployment"]
    settings.DAST_CONFIG_PATH.write_text(json.dumps(config))
    assert ci.decision(ci.capture(run, timezone.now())[0])[0] == "error"
    assert not ci.live_validity(run, [ev])


def test_gate_plan_excludes_attestation_execution_id_but_keeps_authority_checks(complete, monkeypatch):
    from types import SimpleNamespace

    from core import codeql_ci, sonar_execution
    from core.ci import gate_plan_current

    target, _, _, settings, _ = complete
    run = ScanRun.objects.get(project=target.project)
    settings.TRIVY_PROJECT_IDS = []
    settings.SOURCE_CHECK_PROJECT_IDS = []
    monkeypatch.setattr(codeql_ci, 'all_private', lambda: False)
    monkeypatch.setattr(codeql_ci, 'enabled', lambda *_: False)
    monkeypatch.setattr(sonar_execution, 'binding', lambda *_: None)
    plan = {'network_ref': target.network_ref, 'target': str(target.id),
            'revision': target.revision, 'scanners': ['zap'], 'mode': 'baseline'}
    evidence = [{'plan': {**plan, 'attestation_operation_id': 'execution-only-id'}}]
    gate = SimpleNamespace(run=run, inputs={'jobs': [], 'ci_environments': evidence})
    monkeypatch.setattr(ci, 'configured_plan', lambda _: [plan])
    checked = []
    monkeypatch.setattr(ci, 'live_validity', lambda r, e: checked.append((r, e)) or True)
    assert gate_plan_current(gate)
    assert checked == [(run, evidence)]
    monkeypatch.setattr(ci, 'live_validity', lambda *_: False)
    assert not gate_plan_current(gate)
    monkeypatch.setattr(ci, 'live_validity', lambda *_: True)
    plan['revision'] += 1
    assert not gate_plan_current(gate)
