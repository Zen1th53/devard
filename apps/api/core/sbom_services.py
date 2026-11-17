"""Transactional SBOM projection and dependency admission, under the run row lock."""

from .models import SBOM, Artifact, SBOMComponent, ScannerJob


def save_sbom(job, artifact, inventory, snapshot):
    from scanners.adapters.syft.schema import SCHEMA_SHA256

    sbom = SBOM.objects.create(
        job=job,
        artifact=artifact,
        spec_version=inventory["spec_version"],
        component_count=len(inventory["components"]),
        coverage=inventory["coverage"],
        warnings=inventory["warnings"],
        provenance={
            "scanner": "syft",
            "scanner_version": job.profile["scanner_version"],
            "image": job.profile["image"],
            "platform": job.profile.get("platform", "unknown"),
            "rules_sha256": job.profile["rules_sha256"],
            "archive_sha256": snapshot.archive_sha256,
            "report_sha256": artifact.sha256,
            "schema_sha256": SCHEMA_SHA256,
            "normalization": "runtime-diagnostics-property-added",
        },
    )
    SBOMComponent.objects.bulk_create(
        [SBOMComponent(sbom=sbom, **c) for c in inventory["components"]], batch_size=500
    )
    return sbom


def release_dependencies(run):
    for job in ScannerJob.objects.filter(
        run=run, status="blocked", depends_on__isnull=False
    ).select_related("depends_on"):
        parent = job.depends_on
        seen, cursor, valid = {job.id}, parent, True
        while cursor:
            if cursor.id in seen or cursor.run_id != run.id or len(seen) > 32:
                valid = False
                break
            seen.add(cursor.id)
            cursor = cursor.depends_on
        if not valid:
            job.status, job.coverage, job.diagnostic_code = "failed", "error", "dependency_invalid"
        elif parent.status in {"blocked", "queued", "running", "collecting"}:
            continue
        elif parent.status != "succeeded":
            job.status, job.coverage, job.diagnostic_code = "failed", "error", "dependency_failed"
        else:
            sbom = SBOM.objects.filter(job=parent).first()
            if (
                not sbom
                or not Artifact.objects.filter(
                    id=sbom.artifact_id, attempt__job=parent, attempt__status="succeeded"
                ).exists()
            ):
                job.status, job.coverage, job.diagnostic_code = (
                    "failed",
                    "error",
                    "dependency_artifact_missing",
                )
            elif not sbom.component_count:
                job.status, job.coverage, job.diagnostic_code = (
                    "skipped",
                    "unsupported",
                    "dependency_empty",
                )
            else:
                job.input_artifact = sbom.artifact
                job.status = "queued"
        job.save(update_fields=["status", "coverage", "diagnostic_code", "input_artifact"])
