"""Scoped CI service identity. Tokens cannot authenticate to human or runner APIs."""

import hashlib
import secrets
import uuid
from datetime import timedelta

from django.db import transaction
from django.http import Http404
from django.utils import timezone
from rest_framework import serializers
from rest_framework.authentication import BaseAuthentication, get_authorization_header
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import authorize, has_permission
from .gates import GITLAB_CI_POLICY, digest, evaluate, metadata, pinned_policy
from .gitlab import FetchError, SourceUnavailable, verify_pipeline
from .models import (
    AuditEvent,
    CICheck,
    CIToken,
    CITrust,
    Project,
    RepositoryConnection,
    SourceImport,
)
from .project_views import StrictInput
from .repositories import verified_binding
from .services import Conflict


def token_valid(token):
    token.issued_by.refresh_from_db()
    token.connection.refresh_from_db()
    return (
        token.revoked_at is None
        and token.expires_at > timezone.now()
        and not CITrust.objects.filter(connection=token.connection).exists()
        and token.connection.project_id == token.project_id
        and token.connection.revision == token.connection_revision
        and all(
            has_permission(token.issued_by, token.project, action)
            for action in (
                "credential:write",
                "repository:edit",
                "scan:run:static",
                "gate:evaluate",
            )
        )
    )


def validate_check(check):
    if check.policy.sha256 != digest(check.policy.document):
        raise FetchError("ci_policy_invalid")
    if check.trust_id:
        from .ci_oidc import validate_saved

        return validate_saved(check)
    token = CIToken.objects.select_related("issued_by", "connection", "project").get(
        id=check.token_id
    )
    if not token_valid(token):
        raise FetchError("ci_identity_revoked")
    return verify_pipeline(verified_binding(token.connection), check.context)


def validate_import(row):
    check = CICheck.objects.select_related("policy").filter(source_import=row).first()
    return validate_check(check) if check else None


def token_metadata(row):
    return {
        "id": row.id,
        "name": row.name,
        "created_at": row.created_at,
        "expires_at": row.expires_at,
        "revoked_at": row.revoked_at,
        "usable": token_valid(row),
        "connection_revision": row.connection_revision,
    }


def manager(actor, project_id):
    p = authorize(actor, project_id, "credential:write")
    authorize(actor, project_id, "repository:edit")
    return p


class TokenInput(StrictInput):
    name = serializers.CharField(max_length=100)
    expires_in_hours = serializers.IntegerField(min_value=1, max_value=168, default=24)


class Tokens(APIView):
    def get(self, request, id):
        p = authorize(request.user, id)
        manage = has_permission(request.user, p, "credential:write") and has_permission(
            request.user, p, "repository:edit"
        )
        connection = RepositoryConnection.objects.filter(project=p).first()
        try:
            ready = connection is not None and bool(verified_binding(connection))
        except FetchError:
            ready = False
        rows = CIToken.objects.filter(project=p).order_by("-created_at")[:50] if manage else []
        return Response(
            {
                "can_manage": manage,
                "ready": ready,
                "oidc_required": CITrust.objects.filter(connection=connection).exists()
                if connection
                else False,
                "tokens": [token_metadata(t) for t in rows],
            }
        )

    def post(self, request, id):
        manager(request.user, id)
        data = TokenInput(data=request.data)
        data.is_valid(raise_exception=True)
        raw = "asoc_ci_" + secrets.token_urlsafe(32)
        with transaction.atomic():
            p = Project.objects.select_for_update().get(id=id)
            manager(request.user, id)
            c = RepositoryConnection.objects.filter(project=p).first()
            if not c:
                raise serializers.ValidationError("Сначала подключите GitLab.")
            if CITrust.objects.filter(connection=c).exists():
                raise serializers.ValidationError(
                    "Для проекта настроен OIDC trust. Используйте GitLab ID token; bearer fallback отключён."
                )
            try:
                verified_binding(c)
            except FetchError:
                raise SourceUnavailable() from None
            if (
                CIToken.objects.filter(
                    project=p, revoked_at__isnull=True, expires_at__gt=timezone.now()
                ).count()
                >= 10
            ):
                raise serializers.ValidationError("Отзовите лишние токены: максимум 10 активных.")
            row = CIToken.objects.create(
                project=p,
                connection=c,
                connection_revision=c.revision,
                issued_by=request.user,
                name=data.validated_data["name"],
                token_sha256=hashlib.sha256(raw.encode()).hexdigest(),
                expires_at=timezone.now()
                + timedelta(hours=data.validated_data["expires_in_hours"]),
            )
            AuditEvent.objects.create(
                project=p, actor=request.user, action="ci.token_issued", resource_id=row.id
            )
        response = Response({"token": raw, "metadata": token_metadata(row)}, status=201)
        response["Cache-Control"] = "no-store"
        return response


class Revoke(APIView):
    def post(self, request, id, token_id):
        if request.data:
            raise serializers.ValidationError("No fields accepted")
        manager(request.user, id)
        with transaction.atomic():
            Project.objects.select_for_update().get(id=id)
            manager(request.user, id)
            row = CIToken.objects.filter(project_id=id, id=token_id).first()
            if row is None:
                raise Http404
            if row.revoked_at is None:
                row.revoked_at = timezone.now()
                row.save(update_fields=["revoked_at"])
                AuditEvent.objects.create(
                    project_id=id,
                    actor=request.user,
                    action="ci.token_revoked",
                    resource_id=row.id,
                )
        return Response(token_metadata(row))


class Principal:
    is_authenticated = True


class CIAuthentication(BaseAuthentication):
    def authenticate_header(self, request):
        return "Bearer"

    def authenticate(self, request):
        parts = get_authorization_header(request).split()
        if len(parts) != 2 or parts[0].lower() != b"bearer" or len(parts[1]) > 100:
            raise AuthenticationFailed("CI token required")
        row = (
            CIToken.objects.select_related("issued_by", "connection", "project")
            .filter(token_sha256=hashlib.sha256(parts[1]).hexdigest())
            .first()
        )
        if row is None or not token_valid(row):
            raise AuthenticationFailed("CI identity expired or revoked")
        return Principal(), row


class CIView(APIView):
    authentication_classes = [CIAuthentication]
    permission_classes = [IsAuthenticated]


class ContextInput(StrictInput):
    instance_url = serializers.CharField(max_length=500)
    remote_project_id = serializers.IntegerField(min_value=1, max_value=2**63 - 1)
    pipeline_id = serializers.IntegerField(min_value=1, max_value=2**63 - 1)
    ref = serializers.CharField(max_length=200)
    commit_sha = serializers.RegexField(r"^[a-f0-9]{40}$")
    source = serializers.ChoiceField(choices=["push"])


def check_metadata(check, status="pending", diagnostic=""):
    row = check.source_import
    gate = metadata(check.gate) if check.gate_id else None
    result = {
        "id": check.id,
        "project_id": row.project_id,
        "context": check.context,
        "policy_sha256": check.policy.sha256,
        "source_import_id": row.id,
        "run_id": row.run_id,
        "gate_id": check.gate_id,
        "status": gate["status"] if gate else status,
        "diagnostic_code": (gate.get("invalidation_reason") if gate else None) or diagnostic,
        "expires_at": gate["expires_at"] if gate else None,
    }
    if row.run_id:
        reasons = row.run.profile.get("ci_not_applicable_reasons")
        if reasons:
            result["not_applicable_reasons"] = reasons
    return result


class Checks(CIView):
    def post(self, request):
        payload = ContextInput(data=request.data)
        payload.is_valid(raise_exception=True)
        context = payload.validated_data
        token = request.auth
        try:
            verify_pipeline(verified_binding(token.connection), context)
        except FetchError as exc:
            if exc.code == "ci_context_mismatch":
                raise serializers.ValidationError("Unsupported or mismatched CI context") from None
            raise SourceUnavailable() from None
        with transaction.atomic():
            Project.objects.select_for_update().get(id=token.project_id)
            token.refresh_from_db()
            if not token_valid(token):
                raise AuthenticationFailed("CI identity expired or revoked")
            existing = (
                CICheck.objects.select_related("source_import", "policy", "gate__policy")
                .filter(token=token, pipeline_id=context["pipeline_id"])
                .first()
            )
            if existing:
                if existing.context != context:
                    raise Conflict()
                return Response(check_metadata(existing), status=200)
            check_id = uuid.uuid4()
            row = SourceImport.objects.create(
                project_id=token.project_id,
                connection=token.connection,
                connection_revision=token.connection_revision,
                created_by=token.issued_by,
                ref=context["ref"],
                expected_sha=context["commit_sha"],
                idempotency_key="ci-" + str(check_id),
                request_sha256=digest(context),
            )
            check = CICheck.objects.create(
                id=check_id,
                token=token,
                source_import=row,
                pipeline_id=context["pipeline_id"],
                context=context,
                policy=pinned_policy(GITLAB_CI_POLICY),
            )
            AuditEvent.objects.create(
                project_id=token.project_id,
                actor=token.issued_by,
                action="ci.check_created",
                resource_id=check.id,
            )
        return Response(check_metadata(check), status=202)


def configure_stages(run, context):
    from . import ci_environment, sonar_ci

    sonar_ci.schedule(run, context=context)
    ci_environment.schedule(run)
    planned = set(run.jobs.values_list("scanner", flat=True))
    planned.update(run.profile.get("ci_not_applicable", []))
    if sonar_ci.capture(run) is not None:
        planned.add("sonar")
    for target in run.profile.get("ci_environments", []):
        planned.update(target["scanners"])
    engines = {
        "semgrep",
        "gitleaks",
        "syft",
        "grype",
        "trivy",
        "osv",
        "checkov",
        "sonar",
        "codeql",
        "zap",
        "nuclei",
    }
    run.profile = {**run.profile, "ci_not_configured": sorted(engines - planned)}
    run.save(update_fields=["profile"])


def gate_plan_current(gate):
    """A pass for an earlier scanner set cannot authorize a new merge or release."""
    from django.conf import settings
    from rest_framework.exceptions import APIException

    from . import ci_environment, codeql_ci, sonar_execution
    from .profile import static_job_profile
    from .source_scope import source_paths

    run = gate.run
    if codeql_ci.all_private() and run.snapshot.origin.get("visibility") not in ("private", "internal", "public"):
        return False
    if codeql_ci.enabled(run.project_id, run.snapshot.origin) and codeql_ci.languages_for(
        run.snapshot.manifest
    ):
        profile_digest = digest(codeql_ci.profile_for(run.snapshot.manifest))
        if not any(
            job["scanner"] == "codeql" and job.get("profile_sha256") == profile_digest
            for job in gate.inputs.get("jobs", [])
        ):
            return False
    try:
        recorded = {job["scanner"]: job for job in gate.inputs.get("jobs", [])}
        if ("*" in settings.TRIVY_PROJECT_IDS or str(run.project_id) in settings.TRIVY_PROJECT_IDS) and "trivy" not in recorded:
            return False
        for scanner in {"semgrep", "gitleaks", "syft", "grype", "trivy"} & recorded.keys():
            if not recorded[scanner].get("required", True):
                continue
            current_profile = static_job_profile(scanner)
            if (
                current_profile is None
                or recorded[scanner].get("profile_sha256") != digest(current_profile)
            ):
                return False
        if ("*" in settings.SOURCE_CHECK_PROJECT_IDS or str(run.project_id) in settings.SOURCE_CHECK_PROJECT_IDS):
            from .profile import inventory_profile

            for name in ("osv", "checkov"):
                if not source_paths(name, run.snapshot):
                    continue
                profile = inventory_profile(name)
                if profile is None:
                    return False
                revision = "v2" if profile["id"].endswith("-v2") else "v1"
                active = digest({**profile, "parser_version": f"{name}-ci-{revision}"})
                if not any(j["scanner"] == name and j.get("profile_sha256") == active
                           for j in gate.inputs.get("jobs", [])):
                    return False
        config = sonar_execution.binding(run.project)
        sonar = gate.inputs.get("sonar_ci", {})
        if (
            config
            and "submission" in config
            and any(sonar_execution.supported(f["path"]) for f in run.snapshot.manifest)
        ):
            opts = sonar_execution.options(run, sonar.get("ci_ref"))
            if (
                not opts
                or sonar.get("profile") != opts["profile"]
                or sonar.get("project_key") != opts["project_key"]
                or sonar.get("commit_sha") != opts["commit_sha"]
            ):
                return False
        elif sonar:
            return False
        current = ci_environment.configured_plan(run)
        environments = gate.inputs.get("ci_environments", [])
        expected = {s["network_ref"]: s for s in current}
        # prepare_ci records the execution receipt in the captured plan. It is
        # not an operator setting; live_validity below validates its proof.
        recorded = {
            e["plan"]["network_ref"]: {
                key: value for key, value in e["plan"].items()
                if key != "attestation_operation_id"
            }
            for e in environments
        }
        return expected == recorded and ci_environment.live_validity(run, environments)
    except (APIException, OSError, ValueError):
        return False


def pipeline_progress(run):
    from . import ci_environment, sonar_ci
    from .dast_models import DastRun

    check = CICheck.objects.select_related("gate__policy").filter(source_import__run=run).first()
    if not check:
        return None
    stages = [
        {"scanner": s, "status": state}
        for s, state in run.jobs.order_by("scanner").values_list("scanner", "status")
    ]
    for scanner in run.profile.get("ci_not_applicable", []):
        stage = {"scanner": scanner, "status": "not_applicable"}
        if reason := run.profile.get("ci_not_applicable_reasons", {}).get(scanner):
            stage["reason"] = reason
        stages.append(stage)
    stages.extend(
        {
            "scanner": s,
            "status": "outside_private_scope"
            if s == "codeql" and run.snapshot.origin.get("visibility") in ("public", "internal")
            else "not_configured",
        }
        for s in run.profile.get("ci_not_configured", [])
    )
    sonar = sonar_ci.capture(run)
    if sonar is not None:
        stages.append({"scanner": "sonar", "status": sonar_ci.decision(sonar)[0]})
    for spec in run.profile.get("ci_environments", []):
        for scanner in spec["scanners"]:
            state = (
                DastRun.objects.filter(
                    target_id=spec["target"], idempotency_key=ci_environment.job_key(run, scanner)
                )
                .values_list("status", flat=True)
                .first()
            )
            stages.append(
                {
                    "scanner": scanner,
                    "status": state or ("error" if check.gate_id else "pending"),
                    "target": spec["network_ref"],
                }
            )
    return {
        "pipeline_id": check.pipeline_id,
        "status": metadata(check.gate)["status"] if check.gate_id else "pending",
        "stages": stages,
    }


def advance_gate(check, actor):
    from . import ci_environment, sonar_ci
    from .gates import TERMINAL

    source = check.source_import
    if not source.run_id or check.gate_id:
        return
    run = source.run
    # Source checks run in parallel with static analysis. Gate sealing uses both outcomes.
    sonar_ready = sonar_ci.poll(run)
    environment_ready = ci_environment.poll(run)
    if run.status in TERMINAL and sonar_ready and environment_ready:
        result = evaluate(actor, run.id)
        if result.status != "pending":
            check.gate = result
            check.save(update_fields=["gate"])


class Check(CIView):
    def get(self, request, id):
        with transaction.atomic():
            check = CICheck.objects.select_for_update().filter(id=id, token=request.auth).first()
            if check is None:
                raise Http404
            try:
                validate_check(check)
            except FetchError:
                raise SourceUnavailable() from None
            row = check.source_import
            if row.status in {"failed", "cancelled"}:
                return Response(check_metadata(check, "error", row.diagnostic_code))
            advance_gate(check, check.token.issued_by)
            # Evaluation locks the project. Re-check revocation after any wait on that lock.
            fresh = CIToken.objects.get(id=request.auth.id)
            if not token_valid(fresh):
                raise AuthenticationFailed("CI identity expired or revoked")
            return Response(check_metadata(check))
