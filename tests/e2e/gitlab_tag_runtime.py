"""Real protected tag OIDC evidence + detached target binding on local GitLab CE.

Requires parent-integrated migrations, enrolled runtime runner and control plane.
No secret output; source/merge credentials stay separate. Explicitly read-only
release evidence, not a claim of native GitLab release publication enforcement.
"""

import json
import os
import sys
import time
from urllib.parse import quote

from gitlab_selfhosted_runtime import (
    ROOT,
    base,
    commit,
    gl,
    images,
    private_json,
    remote,
    result_for,
    secret,
    state,
    wait_pipeline,
)

sys.path.insert(0, str(ROOT / "integrations/gitlab"))
from trusted_config import configuration  # noqa: E402


def main():
    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    sys.path.insert(0, str(ROOT / "apps/api"))
    import django

    django.setup()
    from core import merge_broker
    from core.gates import verdict
    from core.gitlab_credentials import provision
    from core.models import CITrust, GateEvaluation, MergeBroker, Project
    from django.contrib.auth import get_user_model
    from rest_framework.test import APIClient

    owner = get_user_model().objects.get(username="owner")
    project = Project.objects.get(id=state["project_id"])
    trust = CITrust.objects.get(connection__project=project)
    old_config = trust.config_path
    file, location = old_config.split("@", 1)
    policy_path, _ = location.rsplit(":", 1)
    policy = gl("GET", "/projects/" + quote(policy_path, safe=""))
    doc = configuration(str(project.id), "http://127.0.0.1:18000", images["JOB_IMAGE"], True)
    policy_commit = gl(
        "POST",
        f"/projects/{policy['id']}/repository/commits",
        json={
            "branch": "main",
            "commit_message": "Trust protected-tag job and pin detached target identity",
            "actions": [
                {"action": "update", "file_path": file, "content": json.dumps(doc, indent=2)}
            ],
        },
    )
    config = file + "@" + policy_path + ":" + policy_commit["id"]
    # Expand the explicitly approved source refs through the normal service; this
    # rotates the connection revision, so trust and broker need reauthorization.
    provision(
        owner,
        project,
        instance_url=base,
        remote_project_id=remote,
        token=secret["source_token"],
        allowed_refs=["main", "feature/*", "v*"],
        approve_instance=False,
    )
    gl("PUT", f"/projects/{remote}", json={"ci_config_path": config})
    human = APIClient()
    human.force_authenticate(owner)
    configured = human.post(
        f"/api/v1/projects/{project.id}/ci-trust",
        {"config_path": config, "runner_ids": trust.runner_ids, "enabled": True},
        format="json",
    )
    assert configured.status_code == 200, configured.data
    broker = MergeBroker.objects.get(connection__project=project)
    bound = human.post(
        f"/api/v1/projects/{project.id}/merge-broker",
        {"secret_ref": broker.secret_ref, "target_ref": broker.target_ref, "enabled": True},
        format="json",
    )
    assert bound.status_code == 200, bound.data
    # CI TrustConfig and credential file are read on each request; restart is not
    # needed here, and changing live workers during a pipeline is avoided.
    evidence = {
        "project_id": str(project.id),
        "remote_project_id": remote,
        "config_path": config,
        "server_edition": state["edition"],
        "publication_enforced": False,
    }
    path = ROOT / ".local/evidence/gitlab-tags.json"
    private_json(path, evidence)
    protected = gl("GET", f"/projects/{remote}/protected_tags")
    if not any(r["name"] == "v*" for r in protected):
        gl(
            "POST",
            f"/projects/{remote}/protected_tags",
            json={"name": "v*", "create_access_level": 40},
        )
    branch = "feature/tag-proof-" + str(int(time.time()))
    gl("POST", f"/projects/{remote}/repository/branches", json={"branch": branch, "ref": "main"})
    clean = commit(
        branch,
        "Fresh source for detached target identity",
        {"demo.py": 'print("protected tag acceptance")\n'},
    )
    mr = gl(
        "POST",
        f"/projects/{remote}/merge_requests",
        json={
            "source_branch": branch,
            "target_branch": "main",
            "title": "Protected tag and target SHA acceptance",
        },
    )
    passed = result_for(wait_pipeline(clean["id"]), "pass")
    assert (
        passed["context"]["target_sha"]
        == gl("GET", f"/projects/{remote}/repository/branches/main")["commit"]["id"]
    )
    evidence["detached_mr"] = {**passed, "mr_iid": mr["iid"]}
    merged = merge_broker.execute(
        owner, project.id, mr["iid"], clean["id"], "tag-runtime-" + str(mr["iid"])
    )
    assert merged.status == "merged", (merged.status, merged.code)
    evidence["merge_commit_sha"] = merged.permit_new_sha
    tag = "v0.1-acceptance-" + str(int(time.time()))
    gl(
        "POST",
        f"/projects/{remote}/repository/tags",
        json={"tag_name": tag, "ref": merged.permit_new_sha},
    )
    deadline = time.monotonic() + 600
    pipeline = None
    while time.monotonic() < deadline:
        rows = gl(
            "GET",
            f"/projects/{remote}/pipelines",
            params={"ref": tag, "order_by": "id", "sort": "desc"},
        )
        if rows:
            pipeline = gl("GET", f"/projects/{remote}/pipelines/{rows[0]['id']}")
            if pipeline["status"] in {"success", "failed", "canceled", "skipped"}:
                break
        time.sleep(2)
    assert pipeline is not None and pipeline["tag"] is True, "Protected tag pipeline not created"
    proof = result_for(pipeline, "pass")
    assert proof["context"]["ref_type"] == "tag" and proof["context"]["ref"] == tag
    evidence["protected_tag"] = proof
    decision = human.get(f"/api/v1/projects/{project.id}/release-decision", {"tag": tag})
    assert (
        decision.status_code == 200
        and decision.data["allowed"]
        and decision.data["publication_enforced"] is False
    ), decision.data
    evidence["release_decision"] = {
        **decision.data,
        "checked_at": decision.data["checked_at"].isoformat(),
        "expires_at": decision.data["expires_at"].isoformat(),
        "gate_id": str(decision.data["gate_id"]),
    }
    tag_gate = GateEvaluation.objects.get(id=proof["gate_id"])
    assert tag_gate.inputs["source"]["commit_sha"] == merged.permit_new_sha
    assert tag_gate.inputs["ci_context"]["ref_type"] == "tag"
    assert all(
        j["status"] == "succeeded" and j["coverage"] == "complete" for j in tag_gate.inputs["jobs"]
    )
    assert verdict(tag_gate.inputs, tag_gate.policy.document)[:2] == (
        tag_gate.status,
        tag_gate.reasons,
    )
    # A real tag move should invalidate release evidence. Do not move a protected
    # acceptance tag; independent unit/integration fixtures cover that mutation.
    evidence["scope"] = {
        "protected_branch_push": True,
        "same_project_detached_mr": True,
        "protected_tag_push": True,
        "fork_mr": False,
        "merged_result": False,
        "merge_train": False,
        "native_release_publication_enforcement": False,
    }
    private_json(path, evidence)
    # Preserve current CI provenance evidence for existing UI acceptance tests.
    old_path = ROOT / ".local/evidence/gitlab-oidc.json"
    old = json.loads(old_path.read_text())
    old["config_path"] = config
    old["final_clean"] = proof
    old["mr_passed"] = evidence["detached_mr"]
    private_json(old_path, old)
    print(
        "Real GitLab protected tag: exact-SHA signed CI + four-scanner PASS; target-bound detached MR merged; release evidence checked (publication enforcement explicitly false)",
        flush=True,
    )


if __name__ == "__main__":
    main()
