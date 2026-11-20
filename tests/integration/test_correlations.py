import pytest
from core import correlations
from core.finding_lifecycle_models import CorrelationEvent, CorrelationLink
from core.models import AuditEvent, Finding, Observation
from django.http import Http404
from rest_framework.exceptions import PermissionDenied

from tests.integration.test_execution import job as job
from tests.integration.test_triage import finding as finding

pytestmark = pytest.mark.django_db


def test_reversible_link_preserves_findings_and_observations_and_history(finding):
    f, analyst, developer, viewer = finding
    other = Finding.objects.create(
        project=f.project,
        title="Other scanner evidence",
        rule_id="other-rule",
        path="other.py",
        severity="high",
        fingerprint="b" * 64,
    )
    original = Observation.objects.count()
    with pytest.raises(PermissionDenied):
        correlations.link(developer, f.id, other.id, "confirmed", "Developer cannot triage")
    row = correlations.link(analyst, f.id, other.id, "hypothesis", "Same suspected data flow")
    assert (
        row.kind == "hypothesis"
        and Finding.objects.count() == 2
        and Observation.objects.count() == original
    )
    changed = correlations.change(
        analyst, row.id, "confirmed", True, "Independent evidence confirms relationship", 1
    )
    assert changed.revision == 2 and changed.kind == "confirmed"
    removed = correlations.change(analyst, row.id, "confirmed", False, "Relationship disproven", 2)
    assert (
        not removed.active
        and CorrelationLink.objects.count() == 1
        and CorrelationEvent.objects.count() == 3
    )
    assert AuditEvent.objects.filter(action="finding.correlation_changed").count() == 3
    assert Finding.objects.count() == 2 and Observation.objects.count() == original
    revived = correlations.change(
        analyst, row.id, "hypothesis", True, "New evidence; hypothesis only", 3
    )
    assert revived.active and revived.revision == 4


def test_cross_project_and_self_link_denied_without_weakening_scope(finding):
    from core.models import Organization, Project

    f, analyst, developer, viewer = finding
    p = Project.objects.create(
        organization=Organization.objects.create(name="private"), name="private"
    )
    other = Finding.objects.create(
        project=p,
        title="Private",
        rule_id="rule",
        path="private",
        severity="high",
        fingerprint="c" * 64,
    )
    with pytest.raises(Http404):
        correlations.link(analyst, f.id, other.id, "confirmed", "Cross project invalid")
    from rest_framework.exceptions import ValidationError

    with pytest.raises(ValidationError):
        correlations.link(analyst, f.id, f.id, "confirmed", "Self invalid")
    assert not CorrelationLink.objects.exists()
