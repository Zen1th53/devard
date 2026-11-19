"""Real GitLab CE hook + four-scanner gate + merge broker/Hold acceptance.

Only the dedicated local project. Expiry probe changes/restores expiry explicitly;
scanner results and PASS inputs are never fabricated. No credential output.
"""

import json
import os
import subprocess
import sys
import time
from datetime import timedelta

from gitlab_selfhosted_runtime import (
    DOCKER,
    ROOT,
    base,
    commit,
    gl,
    http,
    private_json,
    remote,
    result_for,
    state,
    wait_pipeline,
)


def main():
    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    sys.path.insert(0, str(ROOT / "apps/api"))
    import django

    django.setup()
    from core import merge_broker as mb
    from core.models import GateEvaluation, Membership, MergeAttempt
    from django.contrib.auth import get_user_model
    from django.utils import timezone
    from rest_framework.test import APIClient

    owner = get_user_model().objects.get(username="owner")
    approver, _ = get_user_model().objects.get_or_create(username="merge-security-approver")
    Membership.objects.get_or_create(
        project_id=state["project_id"], user=approver, role="security_approver"
    )
    security = APIClient()
    security.force_authenticate(approver)
    management = APIClient()
    management.force_authenticate(owner)
    prefix = "/api/v1/projects/" + state["project_id"]
    path = ROOT / ".local/evidence/gitlab-merge.json"
    if os.environ.get("APPSEC_MERGE_RESUME") == "1":
        evidence = json.loads(path.read_text())
        mr = gl("GET", f"/projects/{remote}/merge_requests/{evidence['mr_iid']}")
        passed = evidence["initial_gate"]
        change = {"id": passed["sha"]}
    else:
        evidence = {
            "real_gitlab": True,
            "remote_project_id": remote,
            "project_id": state["project_id"],
        }
        branch = "feature/merge-broker-" + str(int(time.time()))
        gl(
            "POST",
            f"/projects/{remote}/repository/branches",
            json={"branch": branch, "ref": "main"},
        )
        change = commit(
            branch,
            "Merge admission acceptance: clean source",
            {"demo.py": 'print("merge admission clean source")\n'},
        )
        mr = gl(
            "POST",
            f"/projects/{remote}/merge_requests",
            json={
                "source_branch": branch,
                "target_branch": "main",
                "title": "AppSec merge admission acceptance",
            },
        )
        evidence["mr_iid"] = mr["iid"]
        passed = result_for(wait_pipeline(change["id"]), "pass")
        evidence["initial_gate"] = passed
        path = ROOT / ".local/evidence/gitlab-merge.json"
        private_json(path, evidence)
    gate = GateEvaluation.objects.get(id=passed["gate_id"])
    decision = management.get(prefix + f"/merge-requests/{mr['iid']}/decision")
    assert decision.status_code == 200 and decision.data["allowed"], decision.data
    print("Real green MR: broker preflight allowed", flush=True)
    native = http.put(
        base + f"/api/v4/projects/{remote}/merge_requests/{mr['iid']}/merge",
        json={"sha": change["id"]},
        timeout=30,
    )
    assert native.status_code in {400, 405, 406, 422}, native.status_code
    assert gl("GET", f"/projects/{remote}/merge_requests/{mr['iid']}")["state"] == "opened"
    evidence["direct_merge_denied_http"] = native.status_code
    # Real source identity, simulated clock boundary: restore original evidence expiry.
    original = gate.expires_at
    try:
        GateEvaluation.objects.filter(id=gate.id).update(
            expires_at=timezone.now() - timedelta(seconds=1)
        )
        rejected = mb.execute(
            owner, state["project_id"], mr["iid"], change["id"], "real-expired-" + str(mr["iid"])
        )
        assert rejected.status == "rejected" and rejected.code == "gate_expired", rejected.code
        evidence["expiry_probe"] = "gate_expired (expiry temporarily moved and restored)"
    finally:
        GateEvaluation.objects.filter(id=gate.id).update(expires_at=original)
    wrong = mb.execute(
        owner, state["project_id"], mr["iid"], "a" * 40, "real-wrong-sha-" + str(mr["iid"])
    )
    assert wrong.code == "source_sha_changed"
    evidence["wrong_sha"] = "source_sha_changed"
    hold = security.post(
        prefix + "/security-holds",
        {
            "reason": "Real GitLab merge admission investigation",
            "expires_at": (timezone.now() + timedelta(hours=1)).isoformat(),
            "mr_iid": mr["iid"],
        },
        format="json",
    )
    assert hold.status_code == 201, hold.data
    blocked = mb.execute(
        owner, state["project_id"], mr["iid"], change["id"], "real-hold-" + str(mr["iid"])
    )
    assert blocked.code == "security_hold", blocked.code
    evidence["active_hold"] = "security_hold"
    release = security.post(
        prefix + f"/security-holds/{hold.data['id']}/release",
        {"reason": "Investigation complete; require new CI gate"},
        format="json",
    )
    assert release.status_code == 200
    stale = mb.execute(
        owner, state["project_id"], mr["iid"], change["id"], "real-release-" + str(mr["iid"])
    )
    assert stale.code == "security_context_changed", stale.code
    evidence["release_does_not_revive_pass"] = stale.code
    private_json(path, evidence)
    fresh = gl("POST", f"/projects/{remote}/merge_requests/{mr['iid']}/pipelines")
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        pipeline = gl("GET", f"/projects/{remote}/pipelines/{fresh['id']}")
        if pipeline["status"] in {"success", "failed", "canceled", "skipped"}:
            break
        time.sleep(2)
    new = result_for(pipeline, "pass")
    evidence["fresh_gate"] = new
    # Fresh pass must still fail closed if the server cannot reach admission API.
    subprocess.run(
        [*DOCKER, "stop", "appsec-gitlab-merge-relay"], check=True, stdout=subprocess.DEVNULL
    )
    try:
        outage = mb.execute(
            owner,
            state["project_id"],
            mr["iid"],
            change["id"],
            "real-relay-outage-" + str(mr["iid"]),
        )
        assert outage.status == "rejected" and outage.code == "gitlab_rejected_merge", (
            outage.status,
            outage.code,
        )
        assert gl("GET", f"/projects/{remote}/merge_requests/{mr['iid']}")["state"] == "opened"
        evidence["hook_api_outage"] = "merge denied; MR remains opened"
    finally:
        subprocess.run(
            [*DOCKER, "start", "appsec-gitlab-merge-relay"], check=True, stdout=subprocess.DEVNULL
        )
    from install_merge_hook import wait_relay

    wait_relay()
    result = mb.execute(
        owner, state["project_id"], mr["iid"], change["id"], "real-merge-" + str(mr["iid"])
    )
    assert result.status == "merged", (result.status, result.code)
    actual = gl("GET", f"/projects/{remote}/merge_requests/{mr['iid']}")
    assert actual["state"] == "merged" and actual["merge_commit_sha"] == result.permit_new_sha
    assert result.permit_used_at
    assert (
        mb.execute(
            owner, state["project_id"], mr["iid"], change["id"], "real-merge-" + str(mr["iid"])
        ).id
        == result.id
    )
    evidence["merge"] = {
        "status": result.status,
        "attempt_id": str(result.id),
        "merge_sha": result.permit_new_sha,
        "hook_receipt": True,
        "same_key_same_attempt": True,
    }
    assert (
        MergeAttempt.objects.filter(project_id=state["project_id"], status="unknown").count() == 0
    )
    private_json(path, evidence)
    print(
        "Real GitLab: direct merge denied; expiry/SHA/Hold rejected; release stays stale; new CI passes; hook outage denies; broker merge succeeds",
        flush=True,
    )


if __name__ == "__main__":
    main()
