"""Immutable target-only DAST verdicts, independent of static GitLab merge gates."""

import hashlib
import hmac
import json
import re
from datetime import timedelta

from django.conf import settings
from django.db import transaction
from django.db.models import Q
from django.http import Http404
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from rest_framework import serializers
from rest_framework.exceptions import APIException
from rest_framework.response import Response
from rest_framework.views import APIView

from . import dast, holds, runner_pools
from .authorization import authorize, has_permission
from .dast_gate_models import DastGateEvaluation
from .dast_models import DastOccurrence, DastRun, DastTarget
from .gates import digest, pinned_policy
from .models import AuditEvent, Project
from .runner_identities import usable as runner_usable

POLICY = {
    "version": "dast-target-v1",
    "evaluator_version": "dast-target-gate-v1",
    "required_scanners": ["nuclei", "zap"],
    "required_mode": "baseline",
    "blocking_severities": ["high", "critical"],
    "max_age_seconds": 86400,
    "scope": "approved-target-revision",
    "deployment_mapping_required": False,
    "code_merge_authorization": False,
    "waivers": False,
}
SHA = re.compile(r"^[a-f0-9]{64}$")
IMAGE = re.compile(r"^[A-Za-z0-9./:_-]+@sha256:[a-f0-9]{64}$")
SEVERITIES = {"info", "low", "medium", "high", "critical"}
ACTIVE = {"queued", "running"}


def binding_fingerprint(target):
    b = dast.binding(target)
    data = {
        "target_id": str(target.id),
        "revision": target.revision,
        "origin": target.origin,
        "approved_by_id": target.approved_by_id,
        "approved_at": target.approved_at.isoformat() if target.approved_at else None,
        "network": b["network"],
        "target_container": b["target_container"],
        "isolation": b["isolation"],
        "auth_ref": target.auth_ref,
        "auth": b.get("auth", {}).get(target.auth_ref) if target.auth_ref else None,
        "scanners": b.get("scanners", {}),
        **({"ci_scan_mode": b["ci_scan_mode"]} if "ci_scan_mode" in b else {}),
        **({"ci_scanners": b["ci_scanners"]} if "ci_scanners" in b else {}),
        **({"allowed_modes": b["allowed_modes"]} if "allowed_modes" in b else {}),
        "openapi_sha256": digest(target.openapi),
        "max_rps": target.max_rps,
    }
    for key in [
        "connection",
        "gateway_egress_network",
        "environment_revision",
        "runtime_image",
        "application_image",
        "deployment_attestation",
        "deployment_probe",
    ]:
        if key in b:
            data[key] = b[key]
    if "connection" in b:
        data["selected_runner"] = str(target.environment.runner_id)
        data["selected_runner_revision"] = target.environment.runner.revision if target.environment.runner_id else None
        if target.environment.pool_id:
            data["selected_pool"] = str(target.environment.pool_id)
    if "deployment" in b:
        data["deployment"] = b["deployment"]
    if target.origin.startswith("https://"):
        data["tls_ca_sha256"] = hashlib.sha256(b.get("tls_ca_pem", "").encode()).hexdigest()
    if target.openapi.get("paths"):
        data["path_scope_version"] = 2
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(
        settings.SECRET_KEY.encode(), b"dast-binding-v1:" + raw, hashlib.sha256
    ).hexdigest()


def expected_profile(target, scanner, binding_sha, b=None, *, mode="baseline"):
    b = dast.binding(target) if b is None else b
    profile = b.get("scanners", {}).get(scanner)
    if mode == "active" and scanner != "nikto":
        profile = (profile or {}).get("active")
    if not profile:
        return None
    return {
        **profile,
        **({"deployment": b["deployment"]} if "deployment" in b else {}),
        **(
            {"deployment_attestation": b["deployment_attestation"]}
            if "deployment_attestation" in b
            else {}
        ),
        "mode": mode,
        "max_rps": target.max_rps,
        "openapi_sha256": digest(target.openapi),
        "binding_sha256": binding_sha,
    }


def target_policy(target):
    """Target-only gate covers baseline engines included in the approved scope.

    This does not change mandatory static/CI delivery policies.
    """
    if not hasattr(target, "environment"):
        return POLICY
    scanners = target.environment.template.configuration.get("scanners", {})
    return {**POLICY, "version": "dast-target-v2",
            "required_scanners": sorted(set(POLICY["required_scanners"]) & set(scanners))}


def latest_runs(target):
    return {
        scanner: DastRun.objects.filter(target=target, scanner=scanner)
        .filter(Q(profile__mode__isnull=True) | Q(profile__mode="baseline"))
        .select_related("runner__created_by", "runner__project")
        .order_by("-created_at", "-id")
        .first()
        for scanner in target_policy(target)["required_scanners"]
    }


def runner_current(run):
    return bool(
        run.runner_id
        and run.runner_revision == run.runner.revision
        and runner_pools.worker_permits(run.runner, run.target.project_id)
        and (not hasattr(run.target, "environment") or runner_pools.environment_worker(run.target.environment, run.runner))
        and run.scanner in run.runner.scanners
        and runner_usable(run.runner)
        and (
            not run.target.auth_ref
            or all(
                has_permission(actor, run.target.project, "authprofile:use")
                for actor in [run.created_by, run.runner.created_by]
            )
        )
    )


def capture(target, at, runs_by_scanner=None, *, mode="baseline"):
    project = Project.objects.get(id=target.project_id)
    b = None
    proof = None
    try:
        b = dast.binding(target)
        proof = binding_fingerprint(target)
    except (APIException, ValueError, OSError):
        pass
    runs = []
    for scanner, row in (
        latest_runs(target) if runs_by_scanner is None else runs_by_scanner
    ).items():
        if row is None:
            continue
        expected = expected_profile(target, scanner, proof, b, mode=mode) if b is not None else None
        observations = []
        for occurrence in DastOccurrence.objects.filter(run=row).order_by("id"):
            observations.append(
                {
                    "id": str(occurrence.id),
                    "finding_id": str(occurrence.finding_id),
                    "severity": occurrence.evidence.get("severity", "unknown"),
                    "evidence": occurrence.evidence,
                    "evidence_sha256": digest(occurrence.evidence),
                }
            )
        runs.append(
            {
                "id": str(row.id),
                "scanner": scanner,
                "mode": row.profile.get("mode"),
                "target_revision": row.target_revision,
                "status": row.status,
                "coverage": row.coverage,
                "created_at": row.created_at.isoformat(),
                "finished_at": row.finished_at.isoformat() if row.finished_at else None,
                "image": row.profile.get("image"),
                "license_reviewed": row.profile.get("license_reviewed"),
                "profile_sha256": digest(row.profile),
                "expected_profile_sha256": digest(expected) if expected else None,
                "binding_sha256": row.profile.get("binding_sha256"),
                "report_sha256": row.report_sha256,
                "finalize_sha256": row.finalize_sha256,
                "health": row.health,
                "runner_id": str(row.runner_id) if row.runner_id else None,
                "runner_revision": row.runner_revision,
                "runner_authorized": runner_current(row),
                "observations": observations,
            }
        )
    return {
        "evaluated_at": at.isoformat(),
        "project_id": str(target.project_id),
        "security_revision": project.security_revision,
        "authorization_scope": "target-only",
        "code_merge_authorization": False,
        "deployment_provenance": "unknown",
        "target": {
            "id": str(target.id),
            "revision": target.revision,
            "origin": target.origin,
            "auth_required": bool(target.auth_ref),
            "created_by_id": target.created_by_id,
            "approved_by_id": target.approved_by_id,
            "approved_at": target.approved_at.isoformat() if target.approved_at else None,
            "approval_valid": dast.ready(target),
            "self_approval_permitted": target.created_by_id == target.approved_by_id
            and __import__("core.environments", fromlist=["is_ready"]).is_ready(target) is True,
            "binding_sha256": proof,
        },
        "security_holds": holds.snapshot(target.project_id),
        "runs": runs,
    }


def reason(code, scanner=None, finding_id=None, occurrence_id=None):
    return {
        "code": code,
        "scanner": scanner,
        "finding_id": finding_id,
        "occurrence_id": occurrence_id,
    }


def timestamp(value):
    try:
        result = parse_datetime(value or "")
        return result if result and timezone.is_aware(result) else None
    except (TypeError, ValueError):
        return None


def verdict(inputs, policy):
    """Pure replay of frozen target, profile, health and occurrence evidence."""
    now = timestamp(inputs.get("evaluated_at"))
    target = inputs.get("target", {})
    errors = []
    blockers = []
    deadlines = []
    pending = False
    if not now:
        errors.append(reason("evaluation_time_invalid"))
    approval = timestamp(target.get("approved_at"))
    if (
        not target.get("approval_valid")
        or (
            target.get("created_by_id") == target.get("approved_by_id")
            and target.get("self_approval_permitted") is not True
        )
        or not approval
        or (now and approval > now)
    ):
        errors.append(reason("target_approval_invalid"))
    if not isinstance(target.get("binding_sha256"), str) or not SHA.fullmatch(
        target["binding_sha256"]
    ):
        errors.append(reason("target_binding_unavailable"))
    if (
        inputs.get("authorization_scope") != "target-only"
        or inputs.get("code_merge_authorization") is not False
        or inputs.get("deployment_provenance") != "unknown"
    ):
        errors.append(reason("target_scope_invalid"))
    if inputs.get("security_holds"):
        blockers.append(reason("security_hold"))
    if not policy["required_scanners"]:
        errors.append(reason("baseline_scanners_not_approved"))
    runs = {row.get("scanner"): row for row in inputs.get("runs", [])}
    for scanner in policy["required_scanners"]:
        row = runs.get(scanner)
        if row is None:
            errors.append(reason("missing_scanner", scanner))
            continue
        if row.get("status") in ACTIVE:
            pending = True
        if row.get("status") != "completed" or row.get("coverage") != "complete":
            errors.append(reason("incomplete_scanner", scanner))
        if row.get("mode") != policy["required_mode"] or row.get("target_revision") != target.get(
            "revision"
        ):
            errors.append(reason("target_scan_scope_changed", scanner))
        if not row.get("runner_authorized"):
            errors.append(reason("runner_authority_changed", scanner))
        if (
            row.get("binding_sha256") != target.get("binding_sha256")
            or not row.get("expected_profile_sha256")
            or row.get("profile_sha256") != row["expected_profile_sha256"]
            or not isinstance(row.get("image"), str)
            or not IMAGE.fullmatch(row["image"])
            or row.get("license_reviewed") is not True
        ):
            errors.append(reason("scanner_profile_or_auth_changed", scanner))
        finished = timestamp(row.get("finished_at"))
        if not finished or (now and finished > now):
            errors.append(reason("scanner_time_invalid", scanner))
        else:
            deadlines.append(finished + timedelta(seconds=policy["max_age_seconds"]))
        if any(
            not isinstance(row.get(key), str) or not SHA.fullmatch(row[key])
            for key in ["report_sha256", "finalize_sha256"]
        ):
            errors.append(reason("report_provenance_missing", scanner))
        health = row.get("health") or {}
        if (
            type(health.get("status_code")) is not int
            or not 200 <= health["status_code"] < 300
            or (target.get("auth_required") and health.get("auth_verified") is not True)
        ):
            errors.append(reason("target_auth_unverified", scanner))
        for item in row.get("observations", []):
            evidence = item.get("evidence", {})
            if (
                item.get("evidence_sha256") != digest(evidence)
                or item.get("severity") != evidence.get("severity")
                or evidence.get("profile_sha256") != row.get("profile_sha256")
            ):
                errors.append(
                    reason(
                        "occurrence_provenance_invalid",
                        scanner,
                        item.get("finding_id"),
                        item.get("id"),
                    )
                )
            if item.get("severity") not in SEVERITIES:
                errors.append(
                    reason("unknown_severity", scanner, item.get("finding_id"), item.get("id"))
                )
            elif item["severity"] in policy["blocking_severities"]:
                blockers.append(
                    reason("blocking_severity", scanner, item.get("finding_id"), item.get("id"))
                )
    expires = min(deadlines) if deadlines else None
    if pending:
        return "pending", [reason("analysis_pending")] + errors + blockers, expires
    if expires and now and now >= expires:
        return "expired", [reason("analysis_expired")] + errors + blockers, expires
    return ("error" if errors else "fail" if blockers else "pass"), errors + blockers, expires


@transaction.atomic
def evaluate(actor, project_id, target_id):
    authorize(actor, project_id, "gate:evaluate")
    Project.objects.select_for_update(no_key=True).get(id=project_id)
    authorize(actor, project_id, "gate:evaluate")
    target = (
        DastTarget.objects.filter(id=target_id, project_id=project_id)
        .select_related("project", "created_by", "approved_by")
        .first()
    )
    if target is None:
        raise Http404
    policy = pinned_policy(target_policy(target))
    at = timezone.now()
    inputs = capture(target, at)
    status, reasons, expires = verdict(inputs, policy.document)
    row = DastGateEvaluation.objects.create(
        target=target,
        actor=actor,
        policy=policy,
        evaluated_at=at,
        expires_at=expires,
        status=status,
        inputs=inputs,
        input_sha256=digest(inputs),
        reasons=reasons,
    )
    AuditEvent.objects.create(
        project=target.project, actor=actor, action="dast.gate_evaluated", resource_id=row.id
    )
    return row


def metadata(row):
    status = row.status
    invalidation = None
    target = DastTarget.objects.select_related("project", "approved_by").get(id=row.target_id)
    if row.expires_at and row.expires_at <= timezone.now() and status != "pending":
        status = "expired"
        invalidation = "analysis_expired"
    if row.input_sha256 != digest(row.inputs) or row.policy.sha256 != digest(row.policy.document):
        status = "error"
        invalidation = "gate_integrity_invalid"
    if row.status == "pass":
        if holds.active(target.project_id).exists():
            status = "fail"
            invalidation = "security_hold"
        elif row.inputs.get("security_revision") != target.project.security_revision:
            status = "expired"
            invalidation = "security_context_changed"
        elif row.policy.document != target_policy(target) or row.policy.sha256 != digest(target_policy(target)):
            status = "expired"
            invalidation = "policy_changed"
        else:
            try:
                proof = binding_fingerprint(target)
            except (APIException, ValueError, OSError):
                proof = None
            if (
                not dast.ready(target)
                or (target.approved_by_id == target.created_by_id
                    and __import__("core.environments", fromlist=["is_ready"]).is_ready(target) is not True)
                or target.revision != row.inputs["target"]["revision"]
                or proof != row.inputs["target"]["binding_sha256"]
            ):
                status = "expired"
                invalidation = "target_approval_or_auth_changed"
            else:
                current = latest_runs(target)
                saved = {r["scanner"]: r["id"] for r in row.inputs["runs"]}
                if any(
                    r is None or str(r.id) != saved.get(scanner) or not runner_current(r)
                    for scanner, r in current.items()
                ):
                    status = "expired"
                    invalidation = "scan_context_changed"
    return {
        "id": row.id,
        "target_id": row.target_id,
        "policy": {**row.policy.document, "sha256": row.policy.sha256},
        "evaluated_at": row.evaluated_at,
        "expires_at": row.expires_at,
        "status": status,
        "evaluated_status": row.status,
        "invalidation_reason": invalidation,
        "input_sha256": row.input_sha256,
        "inputs": row.inputs,
        "reasons": row.reasons,
        "authorization_scope": "target-only",
        "deployment_provenance": "unknown",
        "code_merge_authorization": False,
    }


class TargetGate(APIView):
    def get(self, request, id, target_id):
        project = authorize(request.user, id, "gate:read")
        if not DastTarget.objects.filter(id=target_id, project=project).exists():
            raise Http404
        row = (
            DastGateEvaluation.objects.filter(target_id=target_id)
            .select_related("policy")
            .order_by("-evaluated_at", "-id")
            .first()
        )
        return Response(
            {
                "latest": metadata(row) if row else None,
                "can_evaluate": has_permission(request.user, project, "gate:evaluate"),
            }
        )

    def post(self, request, id, target_id):
        if not isinstance(request.data, dict) or request.data:
            raise serializers.ValidationError("No fields accepted; target policy is server-pinned")
        return Response(metadata(evaluate(request.user, id, target_id)), status=201)
