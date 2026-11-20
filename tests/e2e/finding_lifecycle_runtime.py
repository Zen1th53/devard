"""Real GitLab full-scanner source lineage: observed -> fixed -> reopened."""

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
    from core.finding_lifecycle_models import (
        FindingContextState,
        FindingLifecycleEvent,
        FindingReconciliation,
    )
    from core.models import Finding

    branch = "feature/lifecycle-" + str(int(time.time()))
    gl("POST", f"/projects/{remote}/repository/branches", json={"branch": branch, "ref": "main"})
    unsafe = commit(
        branch, "Lifecycle acceptance: vulnerable source", {"lifecycle_demo.py": "eval(value)\n"}
    )
    mr = gl(
        "POST",
        f"/projects/{remote}/merge_requests",
        json={
            "source_branch": branch,
            "target_branch": "main",
            "title": "Comparable finding lifecycle acceptance",
        },
    )
    evidence = {
        "project_id": state["project_id"],
        "mr_iid": mr["iid"],
        "branch": branch,
        "real_four_scanners": True,
    }
    path = ROOT / ".local/evidence/finding-lifecycle.json"
    try:
        first = result_for(wait_pipeline(unsafe["id"]), "fail")
        evidence["observed"] = first
        finding = Finding.objects.get(
            occurrence__observation__attempt__job__run_id=first["run_id"], path="lifecycle_demo.py"
        )
        evidence["finding_id"] = str(finding.id)
        state_row = FindingContextState.objects.get(
            finding=finding, scanner="semgrep", source_scope__ref=branch
        )
        assert state_row.status == "open" and finding.status == "open"
        private_json(path, evidence)
        clean = commit(
            branch,
            "Lifecycle acceptance: remove unsafe eval",
            {"lifecycle_demo.py": 'print("safe lifecycle source")\n'},
        )
        fixed = result_for(wait_pipeline(clean["id"]), "pass")
        evidence["fixed"] = fixed
        finding.refresh_from_db()
        state_row.refresh_from_db()
        assert finding.status == "resolved" and state_row.status == "resolved"
        assert str(state_row.fixed_in_run_id) == fixed["run_id"]
        assert FindingReconciliation.objects.get(run_id=fixed["run_id"]).status == "completed"
        private_json(path, evidence)
        again = commit(
            branch,
            "Lifecycle acceptance: reintroduce unsafe eval",
            {"lifecycle_demo.py": "eval(value)\n"},
        )
        reopened = result_for(wait_pipeline(again["id"]), "fail")
        evidence["reopened"] = reopened
        finding.refresh_from_db()
        state_row.refresh_from_db()
        assert finding.status == "reopened" and state_row.status == "reopened"
        assert FindingLifecycleEvent.objects.filter(context=state_row).count() == 2
        assert finding.occurrence_set.count() == 2
        evidence.update(
            full_comparable_absence_resolved=True,
            reappearance_reopened=True,
            observations_preserved=True,
        )
        private_json(path, evidence)
        print(
            "Real full-scanner GitLab lifecycle: observed -> comparable clean scan resolved -> reappearance reopened; observations retained",
            flush=True,
        )
    finally:
        gl("PUT", f"/projects/{remote}/merge_requests/{mr['iid']}", json={"state_event": "close"})
        gl(
            "DELETE",
            f"/projects/{remote}/repository/branches/" + branch.replace("/", "%2F"),
            expected=(204,),
        )


if __name__ == "__main__":
    main()
