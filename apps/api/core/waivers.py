"""Independent risk acceptance, immutable source scope and replayable gate evidence."""

import hashlib
import json
from datetime import timedelta

from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import transaction
from django.http import Http404
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from rest_framework import serializers
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import accessible_projects, authorize, has_permission
from .models import AuditEvent, CICheck, Finding, Occurrence, Project, SourceSnapshot
from .project_views import StrictInput
from .services import Conflict
from .waiver_models import RiskWaiver

MODE = "finding-source-v1"
LIMIT = 500


def context_fingerprint(source, archive_sha256):
    """Same immutable source can be fetched again; branch/repository still stay scoped."""
    if source.get("kind") == "gitlab":
        context = {
            key: source.get(key)
            for key in (
                "kind",
                "instance_url",
                "remote_project_id",
                "repository_path",
                "ref",
                "commit_sha",
                "tree_sha",
            )
        }
        # Preserve historical branch fingerprints while isolating release tags
        # even if a branch and tag have identical names and commit SHAs.
        if source.get("ref_type") == "tag":
            context["ref_type"] = "tag"
    else:
        context = {"kind": "zip", "archive_sha256": archive_sha256}
    return hashlib.sha256(
        json.dumps(context, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def snapshot_source(snapshot):
    source = dict(snapshot.origin)
    check = CICheck.objects.filter(source_import__run__snapshot=snapshot).first()
    if check and check.context.get("ref_type") == "tag":
        source["ref_type"] = "tag"
    return source


def eligible_observation(item):
    return item.get("severity") in {"high", "critical"} and item.get("scanner") in {
        "semgrep",
        "grype",
    }


def current(row, at=None):
    return (
        row.status == "approved"
        and row.expires_at > (at or timezone.now())
        and row.decided_by_id is not None
        and row.decided_by_id != row.requested_by_id
        and has_permission(row.decided_by, row.finding.project, "waiver:approve")
    )


def metadata(row):
    return {
        "id": row.id,
        "finding_id": row.finding_id,
        "snapshot_id": row.snapshot_id,
        "context_sha256": row.context_sha256,
        "requested_by": row.requested_by.username,
        "requested_by_id": row.requested_by_id,
        "created_at": row.created_at,
        "rationale": row.rationale,
        "compensating_controls": row.compensating_controls,
        "expires_at": row.expires_at,
        "status": row.status,
        "revision": row.revision,
        "decided_by": row.decided_by.username if row.decided_by_id else None,
        "decided_by_id": row.decided_by_id,
        "decided_at": row.decided_at,
        "decision_reason": row.decision_reason,
        "revoked_by": row.revoked_by.username if row.revoked_by_id else None,
        "revoked_at": row.revoked_at,
        "revoke_reason": row.revoke_reason,
        "effective": current(row),
    }


def capture(project_id, source, archive_sha256, observations, at):
    ids = {item["finding_id"] for item in observations if eligible_observation(item)}
    context = context_fingerprint(source, archive_sha256)
    rows = (
        RiskWaiver.objects.filter(
            finding__project_id=project_id,
            finding_id__in=ids,
            context_sha256=context,
            status="approved",
            expires_at__gt=at,
        )
        .select_related("finding__project", "decided_by")
        .order_by("id")
    )
    evidence = []
    for row in rows[: LIMIT + 1]:
        if len(evidence) >= LIMIT:
            raise serializers.ValidationError("Too many active waivers for one evaluation")
        if not current(row, at):
            continue
        evidence.append(
            {
                "id": str(row.id),
                "finding_id": str(row.finding_id),
                "snapshot_id": str(row.snapshot_id),
                "context_sha256": row.context_sha256,
                "revision": row.revision,
                "requested_by_id": row.requested_by_id,
                "approved_by_id": row.decided_by_id,
                "approved_at": row.decided_at.isoformat(),
                "expires_at": row.expires_at.isoformat(),
                "rationale": row.rationale,
                "compensating_controls": row.compensating_controls,
                "approval_reason": row.decision_reason,
            }
        )
    return evidence


def applicable(item, inputs, policy):
    """Pure: old pinned policies and any secret/unknown/incomplete coverage stay blocking."""
    if policy.get("waiver_mode") != MODE or not eligible_observation(item):
        return None
    at = parse_datetime(inputs["evaluated_at"])
    source = dict(inputs.get("source", {}))
    if inputs.get("ci_context", {}).get("ref_type") == "tag":
        source["ref_type"] = "tag"
    context = context_fingerprint(source, inputs["archive_sha256"])
    for row in inputs.get("risk_waivers", []):
        try:
            approved = parse_datetime(row["approved_at"])
            expiry = parse_datetime(row["expires_at"])
            if (
                row["finding_id"] == item["finding_id"]
                and row["context_sha256"] == context
                and type(row["requested_by_id"]) is int
                and row["requested_by_id"] > 0
                and type(row["approved_by_id"]) is int
                and row["approved_by_id"] > 0
                and row["requested_by_id"] != row["approved_by_id"]
                and type(row["revision"]) is int
                and row["revision"] > 0
                and approved
                and expiry
                and timezone.is_aware(approved)
                and timezone.is_aware(expiry)
                and approved <= at < expiry
                and all(
                    isinstance(row[key], str) and len(row[key].strip()) >= minimum
                    for key, minimum in [
                        ("rationale", 10),
                        ("compensating_controls", 10),
                        ("approval_reason", 3),
                    ]
                )
            ):
                return row
        except (KeyError, TypeError, ValueError):
            continue
    return None


def live_validity(inputs):
    """Current authorization for a captured PASS; historical JSON is never rewritten."""
    for saved in inputs.get("risk_waivers", []):
        try:
            row = RiskWaiver.objects.select_related("decided_by", "finding__project").get(
                id=saved["id"]
            )
            if (
                not current(row)
                or row.revision != saved["revision"]
                or str(row.finding_id) != saved["finding_id"]
                or row.context_sha256 != saved["context_sha256"]
                or row.decided_by_id != saved["approved_by_id"]
                or row.requested_by_id != saved["requested_by_id"]
            ):
                return False
        except (RiskWaiver.DoesNotExist, KeyError, TypeError, ValueError, DjangoValidationError):
            return False
    return True


class RequestInput(StrictInput):
    snapshot_id = serializers.UUIDField()
    rationale = serializers.CharField(min_length=10, max_length=2000)
    compensating_controls = serializers.CharField(min_length=10, max_length=4000)
    expires_at = serializers.DateTimeField()

    def validate_expires_at(self, value):
        if not timezone.now() < value <= timezone.now() + timedelta(days=30):
            raise serializers.ValidationError("Waiver expiry must be within the next 30 days")
        return value


class DecisionInput(StrictInput):
    decision = serializers.ChoiceField(choices=["approve", "reject"])
    reason = serializers.CharField(min_length=3, max_length=2000)
    expected_revision = serializers.IntegerField(min_value=0)


class RevokeInput(StrictInput):
    reason = serializers.CharField(min_length=3, max_length=2000)
    expected_revision = serializers.IntegerField(min_value=0)


def finding_for(actor, id, permission="findings:read"):
    finding = Finding.objects.filter(id=id, project__in=accessible_projects(actor)).first()
    if finding is None:
        raise Http404
    authorize(actor, finding.project_id, permission)
    return finding


@transaction.atomic
def request_waiver(actor, finding_id, snapshot_id, rationale, compensating_controls, expires_at):
    if (
        not isinstance(rationale, str)
        or not 10 <= len(rationale.strip()) <= 2000
        or not isinstance(compensating_controls, str)
        or not 10 <= len(compensating_controls.strip()) <= 4000
        or timezone.is_naive(expires_at)
        or not timezone.now() < expires_at <= timezone.now() + timedelta(days=30)
    ):
        raise serializers.ValidationError(
            "Valid rationale, controls and expiry within 30 days required"
        )
    finding = finding_for(actor, finding_id, "waiver:request")
    Project.objects.select_for_update(no_key=True).get(id=finding.project_id)
    authorize(actor, finding.project_id, "waiver:request")
    snapshot = SourceSnapshot.objects.filter(id=snapshot_id, project_id=finding.project_id).first()
    rows = Occurrence.objects.filter(finding=finding, snapshot=snapshot).select_related(
        "observation__attempt__job"
    )
    if snapshot is None or not any(
        eligible_observation(
            {"severity": r.observation.severity, "scanner": r.observation.attempt.job.scanner}
        )
        for r in rows
    ):
        raise serializers.ValidationError(
            "Select a known High/Critical non-secret occurrence in this project"
        )
    context = context_fingerprint(snapshot_source(snapshot), snapshot.archive_sha256)
    if RiskWaiver.objects.filter(
        finding=finding, context_sha256=context, status="requested", expires_at__gt=timezone.now()
    ).exists():
        raise Conflict("A request for this finding/source is already pending")
    row = RiskWaiver.objects.create(
        finding=finding,
        snapshot=snapshot,
        context_sha256=context,
        requested_by=actor,
        rationale=rationale,
        compensating_controls=compensating_controls,
        expires_at=expires_at,
    )
    AuditEvent.objects.create(
        project=finding.project, actor=actor, action="waiver.requested", resource_id=row.id
    )
    return row


@transaction.atomic
def decide(actor, waiver_id, decision, reason, expected_revision):
    if (
        decision not in {"approve", "reject"}
        or not isinstance(reason, str)
        or not 3 <= len(reason.strip()) <= 2000
    ):
        raise serializers.ValidationError("Decision and reason required")
    row = RiskWaiver.objects.filter(
        id=waiver_id, finding__project__in=accessible_projects(actor)
    ).first()
    if row is None:
        raise Http404
    authorize(actor, row.finding.project_id, "waiver:approve")
    project = Project.objects.select_for_update(no_key=True).get(id=row.finding.project_id)
    row = RiskWaiver.objects.select_for_update(of=("self",)).get(id=row.id)
    authorize(actor, project.id, "waiver:approve")
    if row.requested_by_id == actor.id:
        raise PermissionDenied("Requester cannot approve or reject their own waiver")
    if row.revision != expected_revision:
        raise Conflict("Waiver changed; refresh before deciding")
    if row.status != "requested" or row.expires_at <= timezone.now():
        raise Conflict("Only an unexpired pending request can be decided")
    row.status = "approved" if decision == "approve" else "rejected"
    row.decided_by, row.decided_at, row.decision_reason = actor, timezone.now(), reason
    row.revision += 1
    row.save(update_fields=["status", "decided_by", "decided_at", "decision_reason", "revision"])
    if row.status == "approved":
        project.security_revision += 1
        project.save(update_fields=["security_revision"])
    AuditEvent.objects.create(
        project=project, actor=actor, action="waiver." + row.status, resource_id=row.id
    )
    return row


@transaction.atomic
def revoke(actor, waiver_id, reason, expected_revision):
    if not isinstance(reason, str) or not 3 <= len(reason.strip()) <= 2000:
        raise serializers.ValidationError("Revocation reason required")
    row = RiskWaiver.objects.filter(
        id=waiver_id, finding__project__in=accessible_projects(actor)
    ).first()
    if row is None:
        raise Http404
    authorize(actor, row.finding.project_id, "waiver:approve")
    project = Project.objects.select_for_update(no_key=True).get(id=row.finding.project_id)
    row = RiskWaiver.objects.select_for_update(of=("self",)).get(id=row.id)
    authorize(actor, project.id, "waiver:approve")
    if row.revision != expected_revision or row.status != "approved":
        raise Conflict("Only the current approved waiver can be revoked")
    row.status, row.revoked_by, row.revoked_at, row.revoke_reason = (
        "revoked",
        actor,
        timezone.now(),
        reason,
    )
    row.revision += 1
    row.save(update_fields=["status", "revoked_by", "revoked_at", "revoke_reason", "revision"])
    project.security_revision += 1
    project.save(update_fields=["security_revision"])
    AuditEvent.objects.create(
        project=project, actor=actor, action="waiver.revoked", resource_id=row.id
    )
    return row


class FindingWaivers(APIView):
    def get(self, request, id):
        finding = finding_for(request.user, id)
        rows = (
            RiskWaiver.objects.filter(finding=finding)
            .select_related("finding__project", "requested_by", "decided_by", "revoked_by")
            .order_by("-created_at")[:100]
        )
        snapshots = (
            SourceSnapshot.objects.filter(
                occurrence__finding=finding,
                occurrence__observation__severity__in=["high", "critical"],
                occurrence__observation__attempt__job__scanner__in=["semgrep", "grype"],
            )
            .distinct()
            .order_by("-created_at")[:50]
        )
        return Response(
            {
                "results": [metadata(row) for row in rows],
                "snapshots": [
                    {
                        "id": s.id,
                        "archive_sha256": s.archive_sha256,
                        "commit_sha": s.origin.get("commit_sha"),
                        "ref": s.origin.get("ref"),
                        "created_at": s.created_at,
                    }
                    for s in snapshots
                ],
                "can_request": has_permission(request.user, finding.project, "waiver:request")
                and bool(snapshots),
                "can_approve": has_permission(request.user, finding.project, "waiver:approve"),
                "current_user_id": request.user.id,
            }
        )

    def post(self, request, id):
        data = RequestInput(data=request.data)
        data.is_valid(raise_exception=True)
        return Response(
            metadata(request_waiver(request.user, id, **data.validated_data)), status=201
        )


class Decision(APIView):
    def post(self, request, id):
        data = DecisionInput(data=request.data)
        data.is_valid(raise_exception=True)
        return Response(metadata(decide(request.user, id, **data.validated_data)))


class Revoke(APIView):
    def post(self, request, id):
        data = RevokeInput(data=request.data)
        data.is_valid(raise_exception=True)
        return Response(metadata(revoke(request.user, id, **data.validated_data)))
