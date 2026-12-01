"""Real mandatory GitLab CI -> all ASOC scanners -> SonarScanner.NET proof.

Creates a dedicated branch/MR in the owned local acceptance repository. Main is
never modified; source files are a clean minimal C# fixture with no NuGet downloads.
Credentials stay in existing private config files and are never printed.
"""

import argparse
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
os.environ.setdefault("DOCKER_CONTEXT", "colima-appsec-gitlab")
# Standalone script: repository paths must be available before these imports.
sys.path[:0] = [str(ROOT), str(ROOT / "tests/e2e"), str(ROOT / "apps/api")]
from gitlab_selfhosted_runtime import base, gl, http, private_json, remote, state  # noqa: E402

from infra.dev.sonar_demo import basic, sonar  # noqa: E402

PROOF = ROOT / ".local/evidence/sonar-dotnet-gitlab-ci.json"
STATE = ROOT / ".local/sonar-demo/dotnet-ci-state.json"


def setup():
    assert state["instance_url"] == "http://127.0.0.1:8929"
    assert state["repository_path"].startswith("root/appsec-acceptance-")
    project = state["project_id"]
    prefix = f"/projects/{remote}"
    main_sha = gl("GET", prefix + "/repository/branches/main")["commit"]["id"]
    branch = "feature/sonar-dotnet-" + str(int(time.time()))
    gl("POST", prefix + "/repository/branches", json={"branch": branch, "ref": main_sha})
    files = {
        "Fixture.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings></PropertyGroup></Project>\n',
        "NuGet.Config": "<configuration><packageSources><clear /></packageSources></configuration>\n",
        "Calculator.cs": "namespace OwnedAsocFixture;\npublic static class Calculator\n{\n    public static int Add(int first, int second) => first + second;\n}\n",
    }
    tree = gl(
        "GET",
        prefix + "/repository/tree",
        params={"ref": branch, "recursive": True, "per_page": 100},
    )
    old = {row["path"] for row in tree if row["type"] == "blob"}
    actions = [{"action": "delete", "file_path": path} for path in old - files.keys()]
    actions += [
        {"action": "update" if name in old else "create", "file_path": name, "content": content}
        for name, content in files.items()
    ]
    change = gl(
        "POST",
        prefix + "/repository/commits",
        json={
            "branch": branch,
            "commit_message": "Owned minimal C# full ASOC CI acceptance",
            "actions": actions,
        },
    )
    recent = gl(
        "GET",
        prefix + "/merge_requests",
        params={
            "scope": "all",
            "state": "all",
            "order_by": "created_at",
            "sort": "desc",
            "per_page": 1,
        },
    )
    predicted = (recent[0]["iid"] if recent else 0) + 1
    key = "asoc-dotnet-ci-" + str(int(time.time()))
    admin = json.loads((ROOT / ".local/sonar-demo/admin.json").read_text())
    authorization = basic(admin["login"], admin["password"])
    sonar(
        "/api/projects/create",
        authorization,
        {
            "name": "ASOC C# real GitLab CI",
            "project": key,
            "visibility": "public",
            "mainBranch": "main",
        },
    )
    token = sonar(
        "/api/user_tokens/generate",
        authorization,
        {"name": key, "projectKey": key, "type": "PROJECT_ANALYSIS_TOKEN"},
    )["token"]

    def bind(iid):
        config_path = ROOT / ".local/sonar.json"
        config = json.loads(config_path.read_text())
        config["projects"][project].setdefault("ci_ref_projects", {})[
            f"refs/merge-requests/{iid}/head"
        ] = key
        private_json(config_path, config)
        worker_path = ROOT / ".local/sonar-demo/worker.json"
        worker = json.loads(worker_path.read_text())
        worker.setdefault("ci_project_tokens", {})[key] = token
        private_json(worker_path, worker)

    bind(predicted)
    mr = gl(
        "POST",
        prefix + "/merge_requests",
        json={
            "source_branch": branch,
            "target_branch": "main",
            "title": "C# SonarScanner.NET full CI acceptance",
        },
    )
    if mr["iid"] != predicted:
        bind(mr["iid"])
        gl("POST", prefix + f"/merge_requests/{mr['iid']}/pipelines")
    value = {
        "project_id": project,
        "remote_project_id": remote,
        "branch": branch,
        "mr_iid": mr["iid"],
        "commit_sha": change["id"],
        "main_sha": main_sha,
        "sonar_project_key": key,
        "source_files": sorted(files),
        "mr_url": mr["web_url"],
    }
    private_json(STATE, value)
    print(
        json.dumps({"started": True, "mr_iid": mr["iid"], "commit_sha": change["id"]}), flush=True
    )
    return value


def inspect(value, final=False):
    from core.models import CICheck
    from core.tracker_models import SonarSubmission

    pipelines = gl("GET", f"/projects/{remote}/pipelines", params={"sha": value["commit_sha"]})
    if not pipelines:
        return False
    pipeline = gl("GET", f"/projects/{remote}/pipelines/{pipelines[0]['id']}")
    check = (
        CICheck.objects.filter(
            source_import__project_id=value["project_id"], pipeline_id=pipeline["id"]
        )
        .order_by("-created_at")
        .first()
    )
    summary = {"pipeline_id": pipeline["id"], "pipeline_status": pipeline["status"]}
    run = check.source_import.run if check and check.source_import.run_id else None
    if run:
        summary["run_id"] = str(run.id)
        summary["run_status"] = run.status
        summary["jobs"] = list(run.jobs.values("scanner", "status", "coverage", "diagnostic_code"))
        submission = SonarSubmission.objects.filter(run=run).first()
        if submission:
            summary["sonar_submission_status"] = submission.status
            summary["sonar_ci"] = submission.ci_evidence
    print(json.dumps(summary), flush=True)
    if pipeline["status"] not in {"success", "failed", "canceled", "skipped"}:
        return False
    if not final:
        return True
    assert run is not None, "CI did not produce ASOC run"
    assert check.gate_id, "Mandatory CI gate missing"
    assert summary.get("sonar_submission_status") == "submitted", (
        "SonarScanner.NET was not submitted"
    )
    sonar_ci = summary["sonar_ci"]
    assert sonar_ci.get("state") == "found" and sonar_ci.get("profile") == "dotnet-build-v1", (
        "Sonar.NET CE evidence missing"
    )
    assert (
        sonar_ci["commit_sha"] == value["commit_sha"]
        and sonar_ci["project_key"] == value["sonar_project_key"]
    )
    assert all(j["status"] not in {"queued", "running", "blocked"} for j in summary["jobs"]), (
        "Scanner jobs have not completed"
    )
    assert all(
        j["status"] == "succeeded" and j["coverage"] == "complete"
        for j in summary["jobs"]
        if j["scanner"] in {"semgrep", "codeql", "gitleaks"}
    ), "C# source scanners did not complete"
    summary["all_scanners_complete"] = all(
        j["status"] == "succeeded" and j["coverage"] == "complete" for j in summary["jobs"]
    )
    jobs = gl("GET", f"/projects/{remote}/pipelines/{pipeline['id']}/jobs")
    job = next(j for j in jobs if j["name"] == "appsec_gate")
    artifact = http.get(
        base + f"/api/v4/projects/{remote}/jobs/{job['id']}/artifacts/appsec-gate.json", timeout=30
    )
    assert artifact.status_code == 200, "GitLab CI gate artifact missing"
    receipt = artifact.json()
    assert (
        receipt["context"]["commit_sha"] == value["commit_sha"]
        and receipt["context"]["pipeline_id"] == pipeline["id"]
    )
    assert receipt["context"]["mr_iid"] == value["mr_iid"]
    assert (
        gl("GET", f"/projects/{remote}/repository/branches/main")["commit"]["id"]
        == value["main_sha"]
    ), "Main changed during acceptance"
    assert receipt["status"] == check.gate.status
    result = {
        **value,
        **summary,
        "pipeline_url": pipeline["web_url"],
        "gitlab_job_id": job["id"],
        "gate_id": str(check.gate_id),
        "gate_status": check.gate.status,
        "gate_reason_codes": sorted({r["code"] for r in check.gate.reasons}),
        "artifact_verified": True,
        "full_ci_pipeline_acceptance": True,
        "real_gitlab_server": True,
        "main_unchanged": True,
    }
    private_json(PROOF, result)
    print(
        "Verified real C# CI pipeline, exact SHA, terminal scanner outcomes, Sonar.NET CE and GitLab artifact.",
        flush=True,
    )
    return True


def main():
    os.chdir(ROOT)
    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    import django

    django.setup()
    parser = argparse.ArgumentParser()
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    value = json.loads(STATE.read_text()) if args.resume else setup()
    if args.once:
        if not inspect(value, final=True):
            raise RuntimeError("Pipeline is still running; use --resume to wait")
        return
    deadline = time.monotonic() + 1500
    while time.monotonic() < deadline:
        if inspect(value):
            inspect(value, final=True)
            return
        time.sleep(20)
    raise RuntimeError("Full C# GitLab CI did not complete within 25 minutes")


if __name__ == "__main__":
    main()
