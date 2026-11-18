"""Manual, versioned decisions. Scanner observations never override analyst decisions."""

from django.db import transaction
from django.http import Http404
from rest_framework import serializers
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import accessible_projects, authorize
from .models import AuditEvent, Finding, Project, TriageDecision
from .project_views import StrictInput
from .services import Conflict

TRANSITIONS = {
    "open": {"confirmed", "resolved"},
    "confirmed": {"in_progress", "resolved"},
    "in_progress": {"confirmed", "resolved"},
    "resolved": {"reopened"},
    "reopened": {"confirmed", "in_progress", "resolved"},
}


class DecisionInput(StrictInput):
    status = serializers.ChoiceField(choices=Finding.Status.choices)
    disposition = serializers.ChoiceField(choices=Finding._meta.get_field("disposition").choices)
    reason = serializers.CharField(max_length=2000, allow_blank=False, trim_whitespace=True)
    expected_revision = serializers.IntegerField(min_value=0)


@transaction.atomic
def decide(actor, finding_id, status, disposition, reason, expected_revision):
    finding = Finding.objects.filter(id=finding_id, project__in=accessible_projects(actor)).first()
    if finding is None:
        raise Http404
    authorize(actor, finding.project_id, "finding:triage")
    Project.objects.select_for_update().get(id=finding.project_id)
    finding = Finding.objects.select_for_update().get(id=finding.id)
    authorize(actor, finding.project_id, "finding:triage")
    if expected_revision != finding.triage_revision:
        raise Conflict("Решение уже изменено. Обновите находку и повторите действие.")
    if (
        status not in Finding.Status.values
        or disposition not in {"active", "false_positive"}
        or not reason.strip()
        or len(reason) > 2000
    ):
        raise ValidationError("Invalid triage decision")
    if status == finding.status and disposition == finding.disposition:
        raise ValidationError("Решение не изменяет состояние находки.")
    if status != finding.status and status not in TRANSITIONS[finding.status]:
        raise ValidationError("Недопустимый переход статуса.")
    decision = TriageDecision.objects.create(
        finding=finding,
        actor=actor,
        revision=finding.triage_revision + 1,
        previous_status=finding.status,
        status=status,
        previous_disposition=finding.disposition,
        disposition=disposition,
        reason=reason.strip(),
    )
    finding.status, finding.disposition, finding.triage_revision = (
        status,
        disposition,
        decision.revision,
    )
    finding.save(update_fields=["status", "disposition", "triage_revision"])
    AuditEvent.objects.create(
        project=finding.project, actor=actor, action="finding.triaged", resource_id=decision.id
    )
    return decision


def metadata(decision):
    return {
        "id": decision.id,
        "actor": decision.actor.username,
        "actor_id": decision.actor_id,
        "created_at": decision.created_at,
        "revision": decision.revision,
        "previous_status": decision.previous_status,
        "status": decision.status,
        "previous_disposition": decision.previous_disposition,
        "disposition": decision.disposition,
        "reason": decision.reason,
    }


class Triage(APIView):
    def get(self, request, id):
        if not Finding.objects.filter(
            id=id, project__in=accessible_projects(request.user)
        ).exists():
            raise Http404
        query = (
            TriageDecision.objects.filter(finding_id=id)
            .select_related("actor")
            .order_by("-revision")
        )
        cursor = request.query_params.get("before")
        if cursor:
            try:
                revision = int(cursor)
                if revision < 1:
                    raise ValueError()
            except ValueError:
                raise ValidationError("Invalid history cursor") from None
            query = query.filter(revision__lt=revision)
        rows = list(query[:51])
        return Response(
            {
                "results": [metadata(row) for row in rows[:50]],
                "next_cursor": str(rows[49].revision) if len(rows) > 50 else None,
            }
        )

    def post(self, request, id):
        payload = DecisionInput(data=request.data)
        payload.is_valid(raise_exception=True)
        decision = decide(request.user, id, **payload.validated_data)
        return Response(metadata(decision), status=201)
