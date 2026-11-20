"""Reasoned reversible links; never collapse findings or discard observations."""

from django.db import transaction
from django.http import Http404
from rest_framework import serializers
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import accessible_projects, authorize, has_permission
from .finding_lifecycle_models import CorrelationEvent, CorrelationLink
from .models import AuditEvent, Finding, Project
from .project_views import StrictInput
from .services import Conflict


class LinkInput(StrictInput):
    target_finding_id = serializers.UUIDField()
    kind = serializers.ChoiceField(choices=["hypothesis", "confirmed"])
    reason = serializers.CharField(min_length=3, max_length=2000)


class ChangeInput(StrictInput):
    kind = serializers.ChoiceField(choices=["hypothesis", "confirmed"])
    active = serializers.BooleanField()
    reason = serializers.CharField(min_length=3, max_length=2000)
    expected_revision = serializers.IntegerField(min_value=1)


def get_finding(actor, id):
    row = Finding.objects.filter(id=id, project__in=accessible_projects(actor)).first()
    if row is None:
        raise Http404
    return row


def save_event(row, actor):
    event = CorrelationEvent.objects.create(
        link=row,
        actor=actor,
        revision=row.revision,
        kind=row.kind,
        active=row.active,
        reason=row.reason,
    )
    AuditEvent.objects.create(
        project=row.left.project,
        actor=actor,
        action="finding.correlation_changed",
        resource_id=event.id,
    )


@transaction.atomic
def link(actor, finding_id, target_finding_id, kind, reason):
    finding = get_finding(actor, finding_id)
    authorize(actor, finding.project_id, "finding:triage")
    Project.objects.select_for_update(no_key=True).get(id=finding.project_id)
    authorize(actor, finding.project_id, "finding:triage")
    target = Finding.objects.filter(id=target_finding_id, project_id=finding.project_id).first()
    if target is None:
        raise Http404
    if finding.id == target.id:
        raise serializers.ValidationError("A finding cannot correlate with itself")
    left, right = sorted([finding, target], key=lambda f: f.id)
    if CorrelationLink.objects.filter(left=left, right=right).exists():
        raise Conflict("The pair already exists; change the existing link with its revision")
    row = CorrelationLink.objects.create(
        left=left, right=right, kind=kind, reason=reason, revision=1, updated_by=actor
    )
    save_event(row, actor)
    return row


@transaction.atomic
def change(actor, id, kind, active, reason, expected_revision):
    row = CorrelationLink.objects.filter(
        id=id, left__project__in=accessible_projects(actor)
    ).first()
    if row is None:
        raise Http404
    authorize(actor, row.left.project_id, "finding:triage")
    Project.objects.select_for_update(no_key=True).get(id=row.left.project_id)
    row = CorrelationLink.objects.select_for_update(of=("self",)).get(id=row.id)
    authorize(actor, row.left.project_id, "finding:triage")
    if row.revision != expected_revision:
        raise Conflict("Correlation changed; refresh first")
    if row.kind == kind and row.active == active:
        raise serializers.ValidationError("No state change")
    row.kind, row.active, row.reason, row.updated_by = kind, active, reason, actor
    row.revision += 1
    row.save(update_fields=["kind", "active", "reason", "updated_by", "revision"])
    save_event(row, actor)
    return row


def metadata(row, finding_id):
    other = row.right if row.left_id == finding_id else row.left
    return {
        "id": row.id,
        "other_finding": {"id": other.id, "title": other.title, "severity": other.severity},
        "kind": row.kind,
        "active": row.active,
        "reason": row.reason,
        "revision": row.revision,
        "updated_by": row.updated_by.username,
        "history": [
            {
                "id": e.id,
                "actor": e.actor.username,
                "created_at": e.created_at,
                "revision": e.revision,
                "kind": e.kind,
                "active": e.active,
                "reason": e.reason,
            }
            for e in row.correlationevent_set.select_related("actor").order_by("-revision")[:50]
        ],
    }


class FindingCorrelations(APIView):
    def get(self, request, id):
        from django.db.models import Q

        finding = get_finding(request.user, id)
        rows = (
            CorrelationLink.objects.filter(Q(left=finding) | Q(right=finding))
            .select_related("left", "right", "updated_by")
            .order_by("-created_at")[:100]
        )
        can = has_permission(request.user, finding.project, "finding:triage")
        candidates = (
            Finding.objects.filter(project=finding.project)
            .exclude(id=finding.id)
            .order_by("-created_at")[:100]
            if can
            else []
        )
        return Response(
            {
                "results": [metadata(row, finding.id) for row in rows],
                "can_manage": can,
                "candidates": [
                    {"id": f.id, "title": f.title, "severity": f.severity} for f in candidates
                ],
            }
        )

    def post(self, request, id):
        data = LinkInput(data=request.data)
        data.is_valid(raise_exception=True)
        row = link(request.user, id, **data.validated_data)
        return Response(metadata(row, id), status=201)


class Change(APIView):
    def post(self, request, id):
        data = ChangeInput(data=request.data)
        data.is_valid(raise_exception=True)
        row = change(request.user, id, **data.validated_data)
        return Response(metadata(row, row.left_id))
