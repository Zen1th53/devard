"""Real detached same-project MR: fail blocks merge, new source SHA passes and merges."""

import json
import time

from gitlab_selfhosted_runtime import (
    ROOT,
    base,
    commit,
    gl,
    http,
    private_json,
    remote,
    result_for,
    wait_pipeline,
)


def main():
    path = ROOT / ".local/evidence/gitlab-oidc.json"
    evidence = json.loads(path.read_text())
    branch = "feature/oidc-" + str(int(time.time()))
    gl("POST", f"/projects/{remote}/repository/branches", json={"branch": branch, "ref": "main"})
    bad = commit(
        branch,
        "MR source with unsafe eval and deleted project-owned gate",
        {"demo.py": "eval(value)\n", ".gitlab-ci.yml": 'fake_success:\n  script: ["true"]\n'},
    )
    mr = gl(
        "POST",
        f"/projects/{remote}/merge_requests",
        json={
            "source_branch": branch,
            "target_branch": "main",
            "title": "OIDC mandatory gate acceptance",
        },
    )
    result = result_for(wait_pipeline(bad["id"]), "fail")
    assert (
        result["context"]["source"] == "merge_request_event"
        and result["context"]["mr_iid"] == mr["iid"]
    )
    denied = http.put(
        base + f"/api/v4/projects/{remote}/merge_requests/{mr['iid']}/merge",
        json={"sha": bad["id"]},
        timeout=30,
    )
    assert denied.status_code in {405, 406}, denied.status_code
    evidence["mr_failed"] = {**result, "merge_http": denied.status_code, "mr_iid": mr["iid"]}
    private_json(path, evidence)
    fixed = commit(
        branch,
        "Fix MR source; latest detached pipeline must be scanned",
        {"demo.py": 'print("safe detached MR source")\n'},
    )
    passed = result_for(wait_pipeline(fixed["id"]), "pass")
    assert passed["sha"] == fixed["id"] and passed["context"]["mr_iid"] == mr["iid"]
    for _ in range(30):
        detail = gl(
            "GET",
            f"/projects/{remote}/merge_requests/{mr['iid']}",
            params={"with_merge_status_recheck": True},
        )
        if detail["detailed_merge_status"] not in {
            "checking",
            "unchecked",
            "preparing",
            "ci_still_running",
        }:
            break
        time.sleep(1)
    merged = http.put(
        base + f"/api/v4/projects/{remote}/merge_requests/{mr['iid']}/merge",
        json={"sha": fixed["id"], "should_remove_source_branch": True},
        timeout=30,
    )
    assert merged.status_code == 200, (merged.status_code, detail["detailed_merge_status"])
    evidence["mr_passed"] = {**passed, "merge_http": merged.status_code, "mr_iid": mr["iid"]}
    evidence["same_project_detached_mr"] = True
    private_json(path, evidence)
    print(
        "Real MR: fail blocks merge, new SHA passes, merge accepted; project YAML/client bypass blocked",
        flush=True,
    )


if __name__ == "__main__":
    main()
