import pytest
from core.models import AuditEvent, FindingComment
from django.contrib.auth import get_user_model

from tests.integration.test_triage import api, finding, job  # noqa: F401

pytestmark = pytest.mark.django_db


def test_comments_permissions_isolation_and_triage_independence(finding):  # noqa: F811
    row, analyst, developer, viewer = finding
    url = f"/api/v1/findings/{row.id}/comments"
    original = (row.status, row.triage_revision)
    assert api(viewer).post(url, {"body": "denied"}, format="json").status_code == 403
    response = api(developer).post(url, {"body": "<script>plain text</script>"}, format="json")
    assert response.status_code == 201
    visible = api(viewer).get(url)
    assert visible.data["items"][0]["body"] == "<script>plain text</script>"
    assert not visible.data["can_comment"]
    stranger = get_user_model().objects.create_user(username="comment-outsider")
    assert api(stranger).get(url).status_code == 404
    assert api(stranger).post(url, {"body": "denied"}, format="json").status_code == 404
    assert api(developer).post(url, {"body": " "}, format="json").status_code == 400
    assert api(developer).post(url, {"body": "x" * 10001}, format="json").status_code == 400
    row.refresh_from_db()
    assert (row.status, row.triage_revision) == original
    assert FindingComment.objects.count() == 1
    assert AuditEvent.objects.filter(action="finding.comment_created").count() == 1
