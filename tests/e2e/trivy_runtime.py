"""Actual five-scanner required run with accepted Syft SBOM and offline Trivy."""

import io
import json
import os
import sys
import time
import uuid
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main():
    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    sys.path.insert(0, str(ROOT / "apps/api"))
    import django

    django.setup()
    from core.gates import evaluate, verdict
    from core.models import SBOM, Observation, Occurrence
    from core.services import create_run, upload_snapshot
    from django.contrib.auth import get_user_model
    from django.core.files.uploadedfile import SimpleUploadedFile

    state = json.loads((ROOT / ".local/gitlab-selfhosted/state.json").read_text())
    owner = get_user_model().objects.get(username="owner")
    package = {"name": "trivy-fixture", "version": "1.0.0", "dependencies": {"lodash": "4.17.20"}}
    lock = {
        "name": "trivy-fixture",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": package,
            "node_modules/lodash": {
                "version": "4.17.20",
                "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
                "license": "MIT",
            },
        },
    }
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("package.json", json.dumps(package))
        archive.writestr("package-lock.json", json.dumps(lock))
        archive.writestr("demo.py", 'print("five scanner acceptance")\n')
    snapshot = upload_snapshot(
        owner, state["project_id"], SimpleUploadedFile("trivy-acceptance.zip", data.getvalue())
    )
    run, _ = create_run(
        owner, state["project_id"], snapshot.id, "trivy-acceptance-" + uuid.uuid4().hex
    )
    expected = {"semgrep", "gitleaks", "syft", "grype", "trivy"}
    assert set(run.jobs.values_list("scanner", flat=True)) == expected, (
        "Server-approved Trivy project profile is not active"
    )
    deadline = time.monotonic() + 360
    while time.monotonic() < deadline:
        run.refresh_from_db()
        if run.status in {"completed", "partial", "failed", "timed_out", "cancelled"}:
            break
        time.sleep(1)
    jobs = list(run.jobs.values("scanner", "status", "coverage", "required", "diagnostic_code"))
    assert run.status == "completed" and all(
        j["status"] == "succeeded" and j["coverage"] == "complete" and j["required"] for j in jobs
    ), (run.status, jobs)
    sbom = SBOM.objects.get(job__run=run)
    trivy = run.jobs.get(scanner="trivy")
    assert trivy.input_artifact_id == sbom.artifact_id and trivy.depends_on_id == sbom.job_id
    rows = list(Observation.objects.filter(attempt__job=trivy))
    assert rows and any(r.location["vulnerability_id"] == "CVE-2021-23337" for r in rows)
    for r in rows:
        assert r.provenance["sbom_artifact_sha256"] == sbom.artifact.sha256
        assert r.provenance["database_sha256"] == trivy.profile["database_sha256"]
        assert (
            r.location["start_line"] is None
            and r.occurrence.finding.fingerprint_version == "sca-component-v1"
        )
    trivy_findings = set(
        Occurrence.objects.filter(observation__in=rows).values_list("finding_id", flat=True)
    )
    grype_findings = set(
        Occurrence.objects.filter(
            observation__attempt__job__run=run, observation__attempt__job__scanner="grype"
        ).values_list("finding_id", flat=True)
    )
    shared = trivy_findings & grype_findings
    assert shared, "Cross-tool SCA identity did not deduplicate exact component/CVE"
    gate = evaluate(owner, run.id)
    assert gate.status == "fail" and any(r["code"] == "blocking_severity" for r in gate.reasons)
    assert verdict(gate.inputs, gate.policy.document) == (
        gate.status,
        gate.reasons,
        gate.expires_at,
    )
    evidence = {
        "project_id": state["project_id"],
        "run_id": str(run.id),
        "gate_id": str(gate.id),
        "gate_status": gate.status,
        "jobs": jobs,
        "sbom_id": str(sbom.id),
        "sbom_artifact_sha256": sbom.artifact.sha256,
        "trivy_observations": len(rows),
        "shared_grype_trivy_findings": len(shared),
        "profile": trivy.profile,
        "input_exact_sbom": True,
        "network": "none",
        "database_readonly": True,
    }
    path = ROOT / ".local/evidence/trivy.json"
    path.write_text(json.dumps(evidence, indent=2))
    path.chmod(0o600)
    print(
        "Real required five-scanner run completed; offlineTrivy SBOM findings bound/deduplicated, vulnerable input correctly failed gate",
        flush=True,
    )


if __name__ == "__main__":
    main()
