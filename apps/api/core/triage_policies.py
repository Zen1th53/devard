"""Versioned organization/project triage policies and durable in-app escalation."""

from copy import deepcopy

from django.db import transaction
from django.http import Http404
from django.utils import timezone
from rest_framework import serializers
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import accessible_projects, authorize, has_permission
from .finding_assessment import candidates
from .models import (
    AuditEvent,
    FindingAssessment,
    FindingNotification,
    FindingTriagePolicy,
    FindingTriagePolicyChange,
    Organization,
    OrganizationMembership,
    Project,
)
from .project_views import StrictInput
from .services import Conflict

DEFAULT = {
    "severity": {"critical": 70, "high": 55, "medium": 35, "low": 15, "info": 5, "unknown": 0},
    "weights": {
        "production": 10,
        "external": 15,
        "critical_service": 5,
        "reachable": 5,
        "secret": 5,
    },
    "sla_days": {"critical": 1, "high": 7, "medium": 30, "low": 90, "info": None, "unknown": None},
    "notifications": True,
    "escalation_days": [1, 3, 7],
}


def validate_policy(data):
    if not isinstance(data, dict) or set(data) != set(DEFAULT):
        raise serializers.ValidationError("Укажите критичность, веса, сроки и правила уведомлений.")
    for section in ["severity", "weights", "sla_days"]:
        if not isinstance(data[section], dict) or set(data[section]) != set(DEFAULT[section]):
            raise serializers.ValidationError("Некорректные поля политики: " + section)
        for value in data[section].values():
            if section == "sla_days" and value is None:
                continue
            maximum = 3650 if section == "sla_days" else 100
            minimum = 1 if section == "sla_days" else 0
            if type(value) is not int or not minimum <= value <= maximum:
                raise serializers.ValidationError("Некорректное значение политики: " + section)
    if type(data["notifications"]) is not bool:
        raise serializers.ValidationError("Укажите состояние уведомлений.")
    stages = data["escalation_days"]
    if (
        not isinstance(stages, list)
        or len(stages) > 10
        or any(type(d) is not int or not 1 <= d <= 3650 for d in stages)
        or stages != sorted(set(stages))
    ):
        raise serializers.ValidationError(
            "Эскалации должны содержать возрастающие уникальные дни просрочки."
        )
    return data


def effective(project):
    row = FindingTriagePolicy.objects.filter(project=project).first()
    if row is None:
        row = FindingTriagePolicy.objects.filter(
            organization_id=project.organization_id, project__isnull=True
        ).first()
    return {
        "scope": "project" if row and row.project_id else "organization" if row else "default",
        "revision": row.revision if row else 0,
        "data": row.data if row else deepcopy(DEFAULT),
    }


class PolicyInput(StrictInput):
    data = serializers.JSONField()
    expected_revision = serializers.IntegerField(min_value=0)
    reason = serializers.CharField(min_length=3, max_length=2000)

    def validate_data(self, value):
        return validate_policy(value)


def org_owner(user, organization_id):
    from .authorization import is_system_admin

    if is_system_admin(user):
        return True
    return (
        user.is_active
        and OrganizationMembership.objects.filter(
            user=user, organization_id=organization_id, role="owner"
        ).exists()
    )


def policy_metadata(row, fallback, can_edit):
    history = (
        FindingTriagePolicyChange.objects.filter(policy=row)
        .select_related("actor")
        .order_by("-revision")[:30]
        if row
        else []
    )
    return {
        "revision": row.revision if row else 0,
        "data": row.data if row else fallback,
        "can_edit": can_edit,
        "history": [
            {
                "revision": h.revision,
                "actor": h.actor.username,
                "reason": h.reason,
                "created_at": h.created_at,
                "data": h.data,
            }
            for h in history
        ],
    }


class ProjectPolicy(APIView):
    def get(self, request, id):
        project = authorize(request.user, id, "project:read")
        row = FindingTriagePolicy.objects.filter(project=project).first()
        return Response(
            {
                **policy_metadata(
                    row,
                    effective(project)["data"],
                    has_permission(request.user, project, "profile:edit"),
                ),
                "effective_scope": effective(project)["scope"],
                "organization_id": str(project.organization_id),
            }
        )

    @transaction.atomic
    def post(self, request, id):
        payload = PolicyInput(data=request.data)
        payload.is_valid(raise_exception=True)
        project = authorize(request.user, id, "profile:edit")
        Organization.objects.select_for_update().get(id=project.organization_id)
        Project.objects.select_for_update().get(id=project.id)
        authorize(request.user, id, "profile:edit")
        row = FindingTriagePolicy.objects.select_for_update().filter(project=project).first()
        return save_policy(
            request.user, payload.validated_data, row, project.organization_id, project
        )


class OrganizationPolicy(APIView):
    def get(self, request, id):
        from .project_services import visible_organizations

        if not visible_organizations(request.user).filter(id=id).exists():
            raise Http404
        row = FindingTriagePolicy.objects.filter(organization_id=id, project__isnull=True).first()
        return Response(policy_metadata(row, deepcopy(DEFAULT), org_owner(request.user, id)))

    @transaction.atomic
    def post(self, request, id):
        if not org_owner(request.user, id):
            raise PermissionDenied()
        payload = PolicyInput(data=request.data)
        payload.is_valid(raise_exception=True)
        Organization.objects.select_for_update().get(id=id)
        if not org_owner(request.user, id):
            raise PermissionDenied()
        row = (
            FindingTriagePolicy.objects.select_for_update()
            .filter(organization_id=id, project__isnull=True)
            .first()
        )
        return save_policy(request.user, payload.validated_data, row, id, None)


def save_policy(actor, data, row, organization_id, project):
    if (row.revision if row else 0) != data["expected_revision"]:
        raise Conflict("Политика уже изменилась. Обновите данные.")
    if row is None:
        row = FindingTriagePolicy(organization_id=organization_id, project=project, revision=0)
    row.revision += 1
    row.data = data["data"]
    row.reason = data["reason"]
    row.updated_by = actor
    row.save()
    FindingTriagePolicyChange.objects.create(
        policy=row, revision=row.revision, data=row.data, actor=actor, reason=row.reason
    )
    if project:
        AuditEvent.objects.create(
            project=project, actor=actor, action="finding.triage_policy_changed", resource_id=row.id
        )
    return Response(policy_metadata(row, row.data, True), status=201)


_cursor = None


def escalate(limit=200):
    """Bounded round-robin pagination keeps old overdue findings from starving later rows."""
    global _cursor
    now = timezone.now()
    base = (
        FindingAssessment.objects.filter(due_at__lte=now, finding__disposition="active")
        .exclude(finding__status="resolved")
        .order_by("id")
    )
    rows = list(
        (base.filter(id__gt=_cursor) if _cursor else base).values_list("id", flat=True)[:limit]
    )
    if not rows and _cursor:
        rows = list(base.values_list("id", flat=True)[:limit])
    _cursor = rows[-1] if len(rows) == limit else None
    return sum(escalate_one(id, now) for id in rows)


@transaction.atomic
def escalate_one(id, now):
    initial = FindingAssessment.objects.filter(id=id).values("finding__project_id").first()
    if initial is None:
        return 0
    Project.objects.select_for_update().get(id=initial["finding__project_id"])
    row = (
        FindingAssessment.objects.select_for_update(of=("self",))
        .select_related("finding__project", "assignee")
        .get(id=id)
    )
    if (
        row.due_at is None
        or row.due_at > now
        or row.finding.status == "resolved"
        or row.finding.disposition != "active"
    ):
        return 0
    project = row.finding.project
    policy = effective(project)["data"]
    if not policy["notifications"]:
        return 0
    age = (now - row.due_at).total_seconds() / 86400
    stages = [0, *[day for day in policy["escalation_days"] if day <= age]]
    users = candidates(project)
    delivered = 0
    for stage in stages:
        recipients = [
            u
            for u in users
            if (stage == 0 and row.assignee_id == u.id)
            or (
                stage > 0
                and (
                    has_permission(u, project, "finding:triage")
                    or has_permission(u, project, "membership:manage")
                )
            )
        ]
        if not row.assignee_id and stage == 0:
            recipients = [u for u in users if has_permission(u, project, "finding:triage")]
        for user in recipients:
            _, created = FindingNotification.objects.get_or_create(
                recipient=user,
                assessment=row,
                due_at=row.due_at,
                escalation_days=stage,
                defaults={"assessment_revision": row.revision},
            )
            delivered += int(created)
    return delivered


class Notifications(APIView):
    def get(self, request):
        query = FindingNotification.objects.filter(
            recipient=request.user,
            assessment__finding__project__in=accessible_projects(request.user),
        ).select_related("assessment__finding__project")
        rows = query.order_by("-created_at")[:100]
        return Response(
            {
                "unread": query.filter(read_at__isnull=True).count(),
                "results": [
                    {
                        "id": str(n.id),
                        "finding_id": str(n.assessment.finding_id),
                        "project": n.assessment.finding.project.name,
                        "title": n.assessment.finding.title,
                        "severity": n.assessment.finding.severity,
                        "due_at": n.due_at,
                        "escalation_days": n.escalation_days,
                        "created_at": n.created_at,
                        "read_at": n.read_at,
                        "current": n.due_at == n.assessment.due_at
                        and n.assessment.finding.status != "resolved"
                        and n.assessment.finding.disposition == "active",
                    }
                    for n in rows
                ],
            }
        )

    def post(self, request):
        try:
            from uuid import UUID

            id = UUID(str(request.data.get("id")))
        except (ValueError, AttributeError):
            raise serializers.ValidationError("Укажите ID уведомления.") from None
        changed = FindingNotification.objects.filter(
            id=id,
            recipient=request.user,
            assessment__finding__project__in=accessible_projects(request.user),
        ).update(read_at=timezone.now())
        if not changed:
            raise Http404
        return Response({"read": True})
