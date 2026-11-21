"""Project-authorized ownership, deadlines and analyst risk context."""

from django.contrib.auth import get_user_model
from django.db import transaction
from django.http import Http404
from django.utils import timezone
from rest_framework import serializers
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import accessible_projects, authorize, has_permission
from .models import AuditEvent, Finding, FindingAssessment, FindingAssessmentChange, Project
from .project_views import StrictInput
from .services import Conflict

CHOICES = {
    "environment": ["unknown", "development", "staging", "production"],
    "exposure": ["unknown", "internal", "external"],
    "business_impact": ["unknown", "standard", "critical"],
    "reachability": ["unknown", "reachable", "unreachable"],
    "confidence": ["unknown", "low", "medium", "high"],
}
FIELDS = ["assignee_id", "team", "due_at", "fix_merge_request", *CHOICES]


class AssessmentInput(StrictInput):
    fix_merge_request = serializers.URLField(max_length=1000, allow_blank=True, required=False)
    assignee_id = serializers.IntegerField(min_value=1, allow_null=True)
    team = serializers.CharField(max_length=200, allow_blank=True)
    due_at = serializers.DateTimeField(allow_null=True)
    environment = serializers.ChoiceField(choices=CHOICES["environment"])
    exposure = serializers.ChoiceField(choices=CHOICES["exposure"])
    business_impact = serializers.ChoiceField(choices=CHOICES["business_impact"])
    reachability = serializers.ChoiceField(choices=CHOICES["reachability"])
    confidence = serializers.ChoiceField(choices=CHOICES["confidence"])
    expected_revision = serializers.IntegerField(min_value=0)
    reason = serializers.CharField(min_length=3, max_length=2000)

    def validate_fix_merge_request(self, value):
        import re
        from urllib.parse import urlsplit

        if not value:
            return value
        parsed = urlsplit(value)
        if (
            parsed.scheme not in {"http", "https"}
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
            or not re.search(r"/-/merge_requests/[1-9][0-9]*$", parsed.path)
        ):
            raise serializers.ValidationError(
                "Укажите HTTP(S) ссылку на GitLab merge request без credentials, query и fragment."
            )
        return value


def values(row):
    result = (
        {key: getattr(row, key) for key in FIELDS}
        if row
        else {
            "assignee_id": None,
            "team": "",
            "due_at": None,
            "fix_merge_request": "",
            **{key: "unknown" for key in CHOICES},
        }
    )
    if result["due_at"]:
        result["due_at"] = result["due_at"].isoformat()
    return result


def candidates(project):
    from .project_services import eligible_users

    # Include direct and inherited membership. A user must still have project read access.
    return [
        user
        for user in eligible_users(project.organization_id).order_by("username")
        if has_permission(user, project, "project:read")
    ]


def metadata(finding, user):
    row = FindingAssessment.objects.filter(finding=finding).select_related("assignee").first()
    changes = (
        FindingAssessmentChange.objects.filter(assessment__finding=finding)
        .select_related("actor")
        .order_by("-revision")[:30]
    )
    can_assign = has_permission(user, finding.project, "finding:assign")
    return {
        **values(row),
        "revision": row.revision if row else 0,
        "assignee": row.assignee.username if row and row.assignee else None,
        "assignee_has_access": bool(
            row and row.assignee and has_permission(row.assignee, finding.project, "project:read")
        ),
        "effective_team": (row.team if row and row.team else finding.project.team_name),
        "overdue": bool(
            row
            and row.due_at
            and row.due_at < timezone.now()
            and finding.status != "resolved"
            and finding.disposition == "active"
        ),
        "can_assign": can_assign,
        "can_assess": has_permission(user, finding.project, "finding:triage"),
        "candidates": [{"id": u.id, "username": u.username} for u in candidates(finding.project)]
        if can_assign
        else [],
        "history": [
            {
                "revision": c.revision,
                "actor": c.actor.username,
                "reason": c.reason,
                "created_at": c.created_at,
                "previous": c.previous,
                "current": c.current,
            }
            for c in changes
        ],
    }


class Assessment(APIView):
    def get(self, request, id):
        finding = (
            Finding.objects.select_related("project")
            .filter(id=id, project__in=accessible_projects(request.user))
            .first()
        )
        if finding is None:
            raise Http404
        return Response(metadata(finding, request.user))

    @transaction.atomic
    def post(self, request, id):
        payload = AssessmentInput(data=request.data)
        payload.is_valid(raise_exception=True)
        data = payload.validated_data
        finding = Finding.objects.filter(
            id=id, project__in=accessible_projects(request.user)
        ).first()
        if finding is None:
            raise Http404
        Project.objects.select_for_update().get(id=finding.project_id)
        finding = Finding.objects.select_for_update().get(id=id)
        row = FindingAssessment.objects.select_for_update().filter(finding=finding).first()
        if (row.revision if row else 0) != data["expected_revision"]:
            raise Conflict("Оценка уже изменена. Обновите карточку.")
        data.setdefault("fix_merge_request", row.fix_merge_request if row else "")
        previous = values(row)
        current = {key: data[key] for key in FIELDS}
        if current["due_at"]:
            current["due_at"] = current["due_at"].isoformat()
        changed = {key for key in FIELDS if previous[key] != current[key]}
        if not changed:
            raise serializers.ValidationError("Нет изменений.")
        if changed & {"assignee_id", "team", "due_at", "fix_merge_request"}:
            authorize(request.user, finding.project_id, "finding:assign")
        if changed & CHOICES.keys():
            authorize(request.user, finding.project_id, "finding:triage")
        if data["assignee_id"] is not None:
            assignee = (
                get_user_model().objects.filter(pk=data["assignee_id"], is_active=True).first()
            )
            if assignee is None or not has_permission(assignee, finding.project, "project:read"):
                raise serializers.ValidationError("Исполнитель должен иметь доступ к проекту.")
        if row is None:
            row = FindingAssessment(finding=finding)
        for key in FIELDS:
            setattr(row, key, data[key])
        row.revision += 1
        row.save()
        change = FindingAssessmentChange.objects.create(
            assessment=row,
            actor=request.user,
            revision=row.revision,
            reason=data["reason"],
            previous=previous,
            current=current,
        )
        AuditEvent.objects.create(
            project_id=finding.project_id,
            actor=request.user,
            action="finding.assessment_changed",
            resource_id=change.id,
        )
        return Response(metadata(finding, request.user), status=201)
