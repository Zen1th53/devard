"""Probe real GitLab merge boundaries and leave the dedicated test repository clean."""

import json
import time

from gitlab_selfhosted_runtime import (
    PRIVATE,
    ROOT,
    base,
    ci,
    commit,
    gl,
    http,
    private_json,
    remote,
    result_for,
    secret,
    state,
    wait_pipeline,
)


def main():
    evidence_path = ROOT / ".local/evidence/gitlab-selfhosted.json"
    evidence = json.loads(evidence_path.read_text())
    branch = "acceptance-bypass-" + str(int(time.time()))
    gl("POST", f"/projects/{remote}/repository/branches", json={"branch": branch, "ref": "main"})
    settings = gl("GET", f"/projects/{remote}")
    assert settings["only_allow_merge_if_pipeline_succeeds"] is True
    unsafe = (
        'probe_without_appsec:\n  tags: [appsec-local]\n  script:\n    - python3 -c "print(123)"\n'
    )
    changed = commit(
        branch,
        "Probe: remove AppSec job in the test repository",
        {".gitlab-ci.yml": unsafe, "demo.py": "eval(value)\n"},
    )
    pipeline = wait_pipeline(changed["id"])
    assert pipeline["status"] == "success"
    jobs = gl("GET", f"/projects/{remote}/pipelines/{pipeline['id']}/jobs")
    assert not any(j["name"] == "appsec_gate" for j in jobs)
    mr = gl(
        "POST",
        f"/projects/{remote}/merge_requests",
        json={
            "source_branch": branch,
            "target_branch": "main",
            "title": "Acceptance probe: pipeline success without AppSec",
        },
    )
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
    response = http.put(
        base + f"/api/v4/projects/{remote}/merge_requests/{mr['iid']}/merge",
        json={"sha": changed["id"], "should_remove_source_branch": True},
        timeout=30,
    )
    bypassed = response.status_code == 200
    evidence["merge_probe"] = {
        "pipeline_id": pipeline["id"],
        "pipeline_status": pipeline["status"],
        "mr_iid": mr["iid"],
        "merge_http": response.status_code,
        "appsec_job_present": False,
        "merge_succeeded_without_appsec": bypassed,
        "scope": "dedicated disposable acceptance repository only",
    }
    print(
        "Merge probe: pipeline passed with no AppSec job; merge HTTP " + str(response.status_code),
        flush=True,
    )
    private_json(evidence_path, evidence)
    if not bypassed:
        gl("PUT", f"/projects/{remote}/merge_requests/{mr['iid']}", json={"state_event": "close"})
    # Restore the approved job and safe source even when the bypass probe merged.
    yaml = (
        (ROOT / "integrations/gitlab/appsec.gitlab-ci.yml")
        .read_text()
        .replace("  stage: test", "  tags: [appsec-local]\n  stage: test")
    )
    restored = commit(
        "main",
        "Restore approved gate after isolated bypass probe",
        {".gitlab-ci.yml": yaml, "demo.py": 'print("clean source after probe")\n'},
    )
    evidence["clean_after_probe"] = result_for(wait_pipeline(restored["id"]), "pass")
    # Real project-scoped GitLab credential revocation must prevent using a saved pass.
    deleted = http.delete(
        base + f"/api/v4/projects/{remote}/access_tokens/{secret['source_token_id']}", timeout=20
    )
    assert deleted.status_code == 204
    denied = ci("GET", "/ci/checks/" + evidence["clean_after_probe"]["id"])
    assert denied.status_code == 503
    evidence["gitlab_credential_revocation_http"] = 503
    # Replace the source credential through the same authorized provisioning implementation.
    from datetime import date, timedelta

    new = gl(
        "POST",
        f"/projects/{remote}/access_tokens",
        json={
            "name": "appsec-source-read-only-rotated",
            "scopes": ["read_api", "read_repository"],
            "access_level": 30,
            "expires_at": str(date.today() + timedelta(days=7)),
        },
    )
    secret["source_token"] = new["token"]
    secret["source_token_id"] = new["id"]
    private_json(PRIVATE / "secrets.json", secret)
    import os
    import sys

    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    sys.path.insert(0, str(ROOT / "apps/api"))
    import django

    django.setup()
    from core.gitlab_credentials import provision
    from core.models import Project
    from django.contrib.auth import get_user_model

    owner = get_user_model().objects.get(username="owner")
    provision(
        owner,
        Project.objects.get(id=state["project_id"]),
        instance_url=base,
        remote_project_id=remote,
        token=new["token"],
        allowed_refs=["main"],
        approve_instance=False,
    )
    assert ci("GET", "/ci/checks/" + evidence["clean_after_probe"]["id"]).status_code == 401
    evidence["connection_rotation_invalidates_ci_http"] = 401
    from core.ci import Tokens
    from rest_framework.test import APIRequestFactory, force_authenticate

    request = APIRequestFactory().post(
        "/", {"name": "GitLab active after source rotation"}, format="json"
    )
    force_authenticate(request, user=owner)
    issued = Tokens.as_view()(request, id=state["project_id"])
    assert issued.status_code == 201
    secret["ci_token"] = issued.data["token"]
    private_json(PRIVATE / "secrets.json", secret)
    from gitlab_selfhosted_runtime import variable

    variable("APPSEC_CI_TOKEN", secret["ci_token"], True)
    final = commit(
        "main",
        "Verify rotated credentials with an actual push",
        {"demo.py": 'print("final clean verified source")\n'},
    )
    evidence["final_clean"] = result_for(wait_pipeline(final["id"]), "pass")
    private_json(evidence_path, evidence)
    print("Source/CI credential rotation checked; final real GitLab pipeline passes", flush=True)


if __name__ == "__main__":
    main()
