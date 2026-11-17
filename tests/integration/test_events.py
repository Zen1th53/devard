import pytest
from core.events import read_batch, wire_event
from core.models import Membership, Organization, OutboxEvent, Project, ScanRun, SourceSnapshot
from django.contrib.auth import get_user_model
from rest_framework.exceptions import PermissionDenied
from rest_framework.test import APIClient

pytestmark = pytest.mark.django_db(transaction=True)


def test_durable_replay_is_scoped_and_source_free_and_revocable():
    user = get_user_model().objects.create_user(username="viewer")
    org = Organization.objects.create(name="Org")
    project = Project.objects.create(organization=org, name="A")
    foreign = Project.objects.create(organization=org, name="B")
    membership = Membership.objects.create(user=user, project=project, role="viewer")
    snapshot = SourceSnapshot.objects.create(
        project=project, uploaded_by=user, archive_sha256="a" * 64, object_key="unused", manifest=[]
    )
    run = ScanRun.objects.create(
        project=project,
        snapshot=snapshot,
        created_by=user,
        idempotency_key="test",
        request_sha256="a" * 64,
        profile={},
    )
    first = OutboxEvent.objects.create(
        run=run, kind="run.created", payload={"status": "pending", "snippet": "DO_NOT_SEND_SOURCE"}
    )
    last = OutboxEvent.objects.create(run=run, kind="run.state", payload={"status": "running"})
    assert [event.id for event in read_batch(user.id, run.id, project.id, None)] == [
        first.id,
        last.id,
    ]
    assert [
        event.id for event in read_batch(user.id, run.id, project.id, (first.created_at, first.id))
    ] == [last.id]
    assert "DO_NOT_SEND_SOURCE" not in wire_event(first)
    client = APIClient()
    client.force_authenticate(user)
    stream_response = client.get(
        f"/api/v1/scan-runs/{run.id}/events", HTTP_ACCEPT="text/event-stream"
    )
    assert stream_response.status_code == 200 and stream_response.streaming
    stream_response.close()
    assert (
        client.get(f"/api/v1/scan-runs/{run.id}/events", HTTP_LAST_EVENT_ID="invalid").status_code
        == 400
    )
    with pytest.raises(Exception) as failure:
        read_batch(user.id, run.id, foreign.id, None)
    assert failure.type.__name__ == "Http404"
    membership.delete()
    with pytest.raises(Exception) as failure:
        read_batch(user.id, run.id, project.id, None)
    assert failure.type.__name__ == "Http404"


def test_inactive_user_cannot_continue_existing_stream():
    user = get_user_model().objects.create_user(username="inactive", is_active=False)
    with pytest.raises(PermissionDenied):
        read_batch(user.id, None, None, None)


def test_revoked_session_stops_an_existing_stream():
    user = get_user_model().objects.create_user(username="logged-out")
    with pytest.raises(PermissionDenied):
        read_batch(user.id, None, None, None, session_key="revoked-session")
