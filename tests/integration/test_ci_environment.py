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


def test_environment_sequence_and_commit_bound_evidence(complete):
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
    settings.DAST_CONFIG_PATH.write_text(json.dumps(config))
    ci.schedule(run)
    for scanner in ("nuclei", "zap"):
        with transaction.atomic():
            assert not ci.poll(run)
            assert not ci.poll(run)
        row = target.dastrun_set.get(idempotency_key=ci.job_key(run, scanner))
        assert row.profile["deployment"] == deployment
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
