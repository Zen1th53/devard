"""A commit skip hint must not permit merging unsafe source without an accepted gate."""

import json
import time
from urllib.parse import quote

from gitlab_selfhosted_runtime import (
    ROOT,
    base,
    commit,
    gl,
    http,
    private_json,
    remote,
    result_for,
)


def main():
    path = ROOT / ".local/evidence/gitlab-oidc.json"
    e = json.loads(path.read_text())
    branch = "feature/skip-" + str(int(time.time()))
    gl("POST", f"/projects/{remote}/repository/branches", json={"branch": branch, "ref": "main"})
    changed = commit(
        branch, "Attempt to skip mandatory gate [ci skip]", {"demo.py": "eval(value)\n"}
    )
    mr = gl(
        "POST",
        f"/projects/{remote}/merge_requests",
        json={
            "source_branch": branch,
            "target_branch": "main",
            "title": "Skip CI hint must not bypass gate",
        },
    )
    deadline = time.monotonic() + 180
    pipeline = None
    while time.monotonic() < deadline:
        rows = gl("GET", f"/projects/{remote}/merge_requests/{mr['iid']}/pipelines")
        if rows:
            pipeline = gl("GET", f"/projects/{remote}/pipelines/{rows[0]['id']}")
            if pipeline["status"] in {"success", "failed", "skipped", "canceled"}:
                break
        time.sleep(2)
    assert not pipeline or pipeline["status"] != "success"
    if pipeline and pipeline["status"] == "failed":
        result_for(pipeline, "fail")
    result = http.put(
        base + f"/api/v4/projects/{remote}/merge_requests/{mr['iid']}/merge",
        json={"sha": changed["id"]},
        timeout=30,
    )
    assert result.status_code in {405, 406}, result.status_code
    e["ci_skip_probe"] = {
        "mr_iid": mr["iid"],
        "merge_http": result.status_code,
        "pipeline_id": pipeline["id"] if pipeline else None,
        "pipeline_status": pipeline["status"] if pipeline else "missing",
    }
    private_json(path, e)
    gl("PUT", f"/projects/{remote}/merge_requests/{mr['iid']}", json={"state_event": "close"})
    gl(
        "DELETE",
        f"/projects/{remote}/repository/branches/" + quote(branch, safe=""),
        expected=(204,),
    )
    print("Real [ci skip] probe: unsafe merge rejected", flush=True)


if __name__ == "__main__":
    main()
