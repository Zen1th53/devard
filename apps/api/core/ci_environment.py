"""Passive CI checks on the approved deployment of this particular GitLab revision."""

from django.http import Http404
from rest_framework.exceptions import APIException

from . import dast, dast_gates
from .dast_models import DastRun, DastTarget
from .models import Project
from .services import Conflict


def configured_plan(run):
    # The operator can bind a project even before the environment has finished deploying.
    bindings = dast.config()["networks"]
    plan = []
    for ref, binding in bindings.items():
        if (
            str(binding.get("project_id")) != str(run.project_id)
            or binding.get("ci_baseline") is not True
        ):
            continue
        mode = binding.get("ci_scan_mode", "baseline")
        scanners = binding.get("ci_scanners") or (
            ["zap"] if binding.get("origin", "").startswith("https://") else ["nuclei", "zap"]
        )
        targets = DastTarget.objects.filter(
            project_id=run.project_id, network_ref=ref, enabled=True
        )
        if binding.get("ci_target_id"):
            targets = targets.filter(pk=binding["ci_target_id"])
        candidates = list(targets[:2])
        target = candidates[0] if len(candidates) == 1 else None
        plan.append(
            {
                "target": str(target.id) if target else None,
                "revision": target.revision if target else None,
                "scanners": scanners,
                "network_ref": ref,
                **({"mode": mode} if "ci_scan_mode" in binding else {}),
            }
        )
    from .environment_models import Environment

    for env in Environment.objects.filter(
        target__project_id=run.project_id, target__enabled=True, configuration__ci_enabled=True
    ).select_related("target"):
        plan.append(
            {
                "target": str(env.target_id),
                "revision": env.target.revision,
                "scanners": env.configuration["ci_scanners"],
                "network_ref": env.target.network_ref,
                "mode": env.configuration["ci_mode"],
            }
        )
    return plan


def schedule(run):
    plan = configured_plan(run)
    if plan:
        run.profile = {**run.profile, "ci_environments": plan}
        run.save(update_fields=["profile"])


def job_key(run, scanner):
    return f"ci-baseline-{run.id}-{scanner}"


def target_for(run, spec):
    target = DastTarget.objects.get(
        project_id=run.project_id, id=spec["target"], revision=spec["revision"]
    )
    binding = dast.binding(target)
    dep = binding.get("deployment_attestation") or binding.get("deployment", {})
    if (
        not dast.ready(target)
        or dep.get("repository") != run.snapshot.origin.get("web_url")
        or dep.get("commit_sha") != run.snapshot.origin.get("commit_sha")
        or not dep.get("image_id")
    ):
        raise ValueError("deployment_mismatch")
    return target


def poll(run):
    plan = run.profile.get("ci_environments", [])
    if not plan:
        return True
    Project.objects.select_for_update(no_key=True).get(id=run.project_id)
    terminal = True
    for spec in plan:
        try:
            from .deployment_attestations import prepare_ci

            if not prepare_ci(run, spec):
                terminal = False
                continue
            target = target_for(run, spec)
            if spec.get("attestation_operation_id"):
                from .environment_models import EnvironmentDeploymentAttestation

                proof = EnvironmentDeploymentAttestation.objects.filter(
                    operation_id=spec["attestation_operation_id"], environment__target=target
                ).first()
                if proof is None or str(proof.id) != dast.binding(target).get(
                    "deployment_attestation", {}
                ).get("id"):
                    raise ValueError("deployment_attestation_not_current")
            for scanner in spec["scanners"]:
                key = job_key(run, scanner)
                row = DastRun.objects.filter(target=target, idempotency_key=key).first()
                if row is None:
                    row, _ = dast.queue_run(
                        run.created_by,
                        run.project_id,
                        {
                            "target_id": target.id,
                            "scanner": scanner,
                            "mode": spec.get("mode", "baseline"),
                        },
                        key,
                    )
                if row.status in dast_gates.ACTIVE:
                    terminal = False
                    break
        except Conflict:
            # A manual scan or a concurrent pipeline holds the one-run target slot.
            terminal = False
        except (DastTarget.DoesNotExist, APIException, Http404, ValueError):
            # Capture records missing/invalid evidence and the gate fails closed.
            continue
    return terminal


def capture(run, at):
    evidence = []
    for spec in run.profile.get("ci_environments", []):
        item = {
            "plan": spec,
            "commit_sha": run.snapshot.origin.get("commit_sha"),
            "repository": run.snapshot.origin.get("web_url"),
        }
        try:
            target = target_for(run, spec)
            if proof := dast.binding(target).get("deployment_attestation"):
                item["deployment_attestation"] = proof
            rows = {
                s: DastRun.objects.filter(target=target, idempotency_key=job_key(run, s)).first()
                for s in spec["scanners"]
            }
            item["inputs"] = dast_gates.capture(target, at, rows, mode=spec.get("mode", "baseline"))
        except (DastTarget.DoesNotExist, APIException, ValueError):
            item["error"] = "ci_deployment_not_verified"
        evidence.append(item)
    return evidence


def decision(item):
    inputs = item.get("inputs")
    if not inputs:
        return "error", "ci_deployment_not_verified", None
    for row in inputs["runs"]:
        remote = row["health"].get("deployment_attestation")
        dep = remote or row["health"].get("deployment", {})
        if row["status"] == "completed" and (
            dep.get("commit_sha") != item["commit_sha"]
            or dep.get("repository") != item["repository"]
            or (
                not dep.get("container_id")
                if not remote
                else not (
                    remote.get("before_verified")
                    and remote.get("after_verified")
                    and remote.get("id")
                )
            )
            or not dep.get("image_id")
        ):
            return "error", "ci_deployment_not_verified", None
    status, reasons, expiry = dast_gates.verdict(
        inputs,
        {
            **dast_gates.POLICY,
            "required_scanners": item["plan"]["scanners"],
            "required_mode": item["plan"].get("mode", "baseline"),
        },
    )
    if proof := item.get("deployment_attestation"):
        from datetime import datetime
        from datetime import timezone as dt_timezone

        proof_expiry = datetime.fromtimestamp(proof["expires_at"], dt_timezone.utc)
        expiry = min(expiry, proof_expiry) if expiry else proof_expiry
        evaluated = dast_gates.timestamp(inputs.get("evaluated_at"))
        if evaluated is None or evaluated >= proof_expiry:
            return "error", "ci_deployment_attestation_expired", expiry
        for row in inputs["runs"]:
            receipt = row["health"].get("deployment_attestation", {})
            if row["status"] == "completed" and receipt.get("id") != proof["id"]:
                return "error", "ci_deployment_attestation_changed", expiry
    return status, reasons[0]["code"] if reasons else "", expiry


def live_validity(run, evidence):
    """Recheck authority and deployment at merge/publication, without scheduling scans."""
    for item in evidence:
        try:
            spec = item["plan"]
            target = target_for(run, spec)
            if dast_gates.binding_fingerprint(target) != item["inputs"]["target"]["binding_sha256"]:
                return False
            for captured in item["inputs"]["runs"]:
                row = DastRun.objects.select_related("runner").get(
                    target=target,
                    pk=captured["id"],
                    idempotency_key=job_key(run, captured["scanner"]),
                )
                if not dast_gates.runner_current(row):
                    return False
        except (DastTarget.DoesNotExist, DastRun.DoesNotExist, APIException, KeyError, ValueError):
            return False
    return True
