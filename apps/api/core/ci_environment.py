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
        scanners = (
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
    dep = binding.get("deployment", {})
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
            target = target_for(run, spec)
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
                            "mode": "baseline",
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
            rows = {
                s: DastRun.objects.filter(target=target, idempotency_key=job_key(run, s)).first()
                for s in spec["scanners"]
            }
            item["inputs"] = dast_gates.capture(target, at, rows)
        except (DastTarget.DoesNotExist, APIException, ValueError):
            item["error"] = "ci_deployment_not_verified"
        evidence.append(item)
    return evidence


def decision(item):
    inputs = item.get("inputs")
    if not inputs:
        return "error", "ci_deployment_not_verified", None
    for row in inputs["runs"]:
        dep = row["health"].get("deployment", {})
        if row["status"] == "completed" and (
            dep.get("commit_sha") != item["commit_sha"]
            or dep.get("repository") != item["repository"]
            or not dep.get("container_id")
            or not dep.get("image_id")
        ):
            return "error", "ci_deployment_not_verified", None
    status, reasons, expiry = dast_gates.verdict(
        inputs,
        {
            **dast_gates.POLICY,
            "required_scanners": item["plan"]["scanners"],
        },
    )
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
