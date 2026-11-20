"""Current-epoch real five-engine GitLab MR/tag acceptance without trust rotation."""

import json
import os
import sys
import time

from gitlab_selfhosted_runtime import (
    ROOT,
    commit,
    gl,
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
    from core import merge_broker
    from core.models import GateEvaluation, Project
    from django.contrib.auth import get_user_model
    from rest_framework.test import APIClient

    owner = get_user_model().objects.get(username="owner")
    project = Project.objects.get(id=state["project_id"])
    metadata = json.loads((ROOT / ".local/is-number-metadata.json").read_text())
    assert (
        metadata["name"] == "is-number"
        and metadata["version"] == "7.0.0"
        and not metadata.get("dependencies")
    )
    package = {
        "name": "clean-five-engine-acceptance",
        "version": "1.0.0",
        "dependencies": {"is-number": "7.0.0"},
    }
    lock = {
        "name": package["name"],
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": package,
            "node_modules/is-number": {
                "version": "7.0.0",
                "resolved": metadata["dist"]["tarball"],
                "integrity": metadata["dist"]["integrity"],
                "license": metadata["license"],
            },
        },
    }
    branch = "feature/five-engine-" + str(int(time.time()))
    gl("POST", f"/projects/{remote}/repository/branches", json={"branch": branch, "ref": "main"})
    clean = commit(
        branch,
        "Five required engines on verified clean package fixture",
        {
            "demo.py": 'print("current five scanner proof")\n',
            "package.json": json.dumps(package),
            "package-lock.json": json.dumps(lock),
        },
    )
    mr = gl(
        "POST",
        f"/projects/{remote}/merge_requests",
        json={
            "source_branch": branch,
            "target_branch": "main",
            "title": "Current five engine MR and tag proof",
        },
    )
    passed = result_for(wait_pipeline(clean["id"]), "pass")
    expected = {"semgrep", "gitleaks", "syft", "grype", "trivy"}

    def validate(proof):
        gate = GateEvaluation.objects.get(id=proof["gate_id"])
        jobs = gate.inputs["jobs"]
        assert {j["scanner"] for j in jobs} == expected
        assert all(
            j["status"] == "succeeded" and j["coverage"] == "complete" and j["required"]
            for j in jobs
        )
        assert gate.inputs["security_revision"] == project.security_revision
        return [
            {
                "scanner": j["scanner"],
                "status": j["status"],
                "coverage": j["coverage"],
                "required": j["required"],
            }
            for j in jobs
        ]

    mr_jobs = validate(passed)
    merged = merge_broker.execute(
        owner, project.id, mr["iid"], clean["id"], "five-engine-" + str(mr["iid"])
    )
    assert merged.status == "merged", (merged.status, merged.code)
    tag = "v0.1-five-engine-" + str(int(time.time()))
    gl(
        "POST",
        f"/projects/{remote}/repository/tags",
        json={"tag_name": tag, "ref": merged.permit_new_sha},
    )
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        rows = gl("GET", f"/projects/{remote}/pipelines", params={"ref": tag})
        if rows:
            pipeline = gl("GET", f"/projects/{remote}/pipelines/{rows[0]['id']}")
            if pipeline["status"] in {"success", "failed", "canceled", "skipped"}:
                break
        time.sleep(2)
    proof = result_for(pipeline, "pass")
    assert proof["context"]["ref_type"] == "tag" and proof["context"]["ref"] == tag
    tag_jobs = validate(proof)
    human = APIClient()
    human.force_authenticate(owner)
    decision_path = f"/api/v1/projects/{project.id}/release-decision"
    candidate = {"tag": tag, "expected_sha": proof["sha"], "expected_pipeline_id": pipeline["id"]}
    decision = human.get(decision_path, candidate)
    stale = human.get(decision_path, {**candidate, "expected_pipeline_id": pipeline["id"] + 1})
    assert stale.data["allowed"] is False and stale.data["code"] == "expected_pipeline_changed"
    assert (
        decision.status_code == 200
        and decision.data["allowed"]
        and not decision.data["publication_enforced"]
    ), decision.data
    evidence = {
        "project_id": str(project.id),
        "security_revision": project.security_revision,
        "detached_mr": {**passed, "mr_iid": mr["iid"]},
        "mr_jobs": mr_jobs,
        "protected_tag": proof,
        "tag_jobs": tag_jobs,
        "merge_commit_sha": merged.permit_new_sha,
        "release_decision": json.loads(json.dumps(decision.data, default=str)),
    }
    private_json(ROOT / ".local/evidence/gitlab-trivy.json", evidence)
    path = ROOT / ".local/evidence/gitlab-oidc.json"
    old = json.loads(path.read_text())
    old["mr_passed"] = evidence["detached_mr"]
    old["final_clean"] = proof
    private_json(path, old)
    print(
        "Real current-epoch five-scanner MR and protected tag PASS; broker merge and read-only release evidence allowed",
        flush=True,
    )


if __name__ == "__main__":
    main()
