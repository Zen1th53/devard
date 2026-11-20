"""Actual four-scanner ZIP risk acceptance and immutable gate replay acceptance."""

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
    from datetime import timedelta

    from core import gates, waivers
    from core.models import Finding, Membership, Project
    from core.project_services import grant_role, revoke_role
    from core.services import create_run, upload_snapshot
    from django.contrib.auth import get_user_model
    from django.core.files.uploadedfile import SimpleUploadedFile
    from django.utils import timezone
    from rest_framework.test import APIRequestFactory, force_authenticate

    owner = get_user_model().objects.get(username="owner")
    reviewer = get_user_model().objects.get(username="viewer")
    project_id = json.loads((ROOT / ".local/evidence/sbom.json").read_text())["project_id"]
    project = Project.objects.get(id=project_id)
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr("waiver_acceptance.py", "eval(value)\n")
        archive.writestr(
            "package.json", json.dumps({"name": "waiver-acceptance", "version": "1.0.0"})
        )
        archive.writestr(
            "package-lock.json",
            json.dumps(
                {
                    "name": "waiver-acceptance",
                    "version": "1.0.0",
                    "lockfileVersion": 3,
                    "packages": {"": {"name": "waiver-acceptance", "version": "1.0.0"}},
                }
            ),
        )
    source = upload_snapshot(
        owner, project.id, SimpleUploadedFile("waiver-acceptance.zip", stream.getvalue())
    )
    run, _ = create_run(owner, project.id, source.id, "waiver-acceptance-" + uuid.uuid4().hex)
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        run.refresh_from_db()
        if run.status in {"completed", "failed", "partial", "cancelled", "timed_out"}:
            break
        time.sleep(1)
    assert run.status == "completed", (
        run.status,
        list(run.jobs.values("scanner", "status", "coverage")),
    )
    assert run.jobs.count() == 4 and all(
        j.status == "succeeded" and j.coverage == "complete" for j in run.jobs.all()
    )
    blocked = gates.evaluate(owner, run.id)
    assert (
        blocked.status == "fail" and blocked.policy.document.get("waiver_mode") == waivers.MODE
    ), (blocked.status, blocked.policy.version)
    finding = Finding.objects.get(
        occurrence__observation__attempt__job__run=run, path="waiver_acceptance.py"
    )
    request = APIRequestFactory().post(
        "/",
        {
            "snapshot_id": str(source.id),
            "rationale": "Dedicated acceptance: temporary risk with constrained usage",
            "compensating_controls": "Dedicated local test environment; no external data or access",
            "expires_at": (timezone.now() + timedelta(hours=2)).isoformat(),
        },
        format="json",
    )
    force_authenticate(request, owner)
    requested = waivers.FindingWaivers.as_view()(request, id=finding.id)
    assert requested.status_code == 201, requested.status_code
    old = Membership.objects.filter(
        project=project, user=reviewer, role="security_approver"
    ).first()
    membership = old or grant_role(owner, project.id, reviewer.id, "security_approver")
    try:
        row = waivers.decide(
            reviewer,
            requested.data["id"],
            "approve",
            "Independent acceptance review of temporary controls",
            0,
        )
        allowed = gates.evaluate(owner, run.id)
        assert allowed.status == "pass", (allowed.status, allowed.reasons)
        assert len(allowed.inputs["risk_waivers"]) == 1
        assert allowed.expires_at <= row.expires_at and waivers.live_validity(allowed.inputs)
        waivers.revoke(reviewer, row.id, "Acceptance completed; temporary exception withdrawn", 1)
        assert gates.metadata(allowed)["status"] != "pass" and allowed.status == "pass"
        assert gates.verdict(allowed.inputs, allowed.policy.document) == (
            allowed.status,
            allowed.reasons,
            allowed.expires_at,
        )
        evidence = {
            "project_id": str(project.id),
            "finding_id": str(finding.id),
            "run_id": str(run.id),
            "snapshot_id": str(source.id),
            "before_gate_id": str(blocked.id),
            "approved_gate_id": str(allowed.id),
            "waiver_id": str(row.id),
            "real_four_scanners": True,
            "before": "fail",
            "approved": "pass",
            "revoke_invalidates_pass": True,
            "historical_replay_identical": True,
            "policy_version": allowed.policy.version,
            "expires_at": allowed.expires_at.isoformat(),
        }
        target = ROOT / ".local/evidence/waivers.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(evidence, indent=2))
        target.chmod(0o600)
        print(
            "Real four-scanner waiver acceptance: fail -> independent approval -> v2 PASS with bounded expiry -> revoked PASS invalid; historical replay identical",
            flush=True,
        )
    finally:
        if old is None:
            revoke_role(owner, project.id, membership.id)


if __name__ == "__main__":
    main()
