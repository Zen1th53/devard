import pytest
from core.execution import cancel, lease
from core.models import (
    Membership,
    Organization,
    OutboxEvent,
    Project,
    ScannerJob,
    ScanRun,
    SourceSnapshot,
)
from core.services import create_run
from django.contrib.auth import get_user_model

from services.orchestrator.activities import advance_scan

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture
def temporal_run(settings, monkeypatch):
    settings.ORCHESTRATION = "temporal"
    monkeypatch.setattr("core.services.active_profile", lambda: {"id": "test-profile"})
    user = get_user_model().objects.create_user(username="temporal-developer")
    org = Organization.objects.create(name="Temporal tests")
    project = Project.objects.create(organization=org, name="Project")
    Membership.objects.create(project=project, user=user, role="developer")
    snapshot = SourceSnapshot.objects.create(
        project=project,
        uploaded_by=user,
        archive_sha256="a" * 64,
        object_key="snapshots/" + "a" * 32 + ".zip",
        manifest=[],
    )
    run, _ = create_run(user, project.id, snapshot.id, "temporal-test")
    return user, run


def test_workflow_activity_gates_queue_and_is_idempotent(temporal_run):
    _, run = temporal_run
    assert run.status == "preparing"
    assert ScannerJob.objects.get(run=run).status == "blocked"
    assert lease("runner") is None
    assert advance_scan(str(run.id)) == "queued"
    assert advance_scan(str(run.id)) == "queued"
    assert OutboxEvent.objects.filter(run=run, kind="run.state").count() == 1
    assert lease("runner")["run_id"] == str(run.id)
    assert advance_scan(str(run.id)) == "running"


def test_cancel_before_workflow_does_not_activate(temporal_run):
    user, run = temporal_run
    cancel(user, run.id)
    assert advance_scan(str(run.id)) == "cancelled"
    assert lease("runner") is None
    assert ScanRun.objects.get(id=run.id).status == "cancelled"
