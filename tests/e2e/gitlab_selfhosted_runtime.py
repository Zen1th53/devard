"""Real GitLab CE + Docker Runner acceptance. Only the dedicated local test project."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import quote

import requests

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "infra/dev/gitlab"))
from install import COMPOSE, DOCKER, PRIVATE, ROOT, private_json  # noqa: E402

state = json.loads((PRIVATE / "state.json").read_text())
secret = json.loads((PRIVATE / "secrets.json").read_text())
images = json.loads((PRIVATE / "images.json").read_text())
base = state["instance_url"]
remote = state["remote_project_id"]
http = requests.Session()
http.trust_env = False
http.headers["PRIVATE-TOKEN"] = secret["admin_token"]


def gl(method, path, expected=(200, 201), **kwargs):
    r = http.request(method, base + "/api/v4" + path, timeout=30, allow_redirects=False, **kwargs)
    if r.status_code not in expected:
        raise RuntimeError("GitLab " + method + " " + path + " returned " + str(r.status_code))
    return r.json() if r.content else None


def ci(method, path, data=None, token=None):
    return requests.request(
        method,
        "http://127.0.0.1:8000/api/v1" + path,
        json=data,
        headers={"Authorization": "Bearer " + (token or secret["ci_token"])},
        timeout=40,
        allow_redirects=False,
    )


def wait_pipeline(sha):
    deadline = time.monotonic() + 600
    while time.monotonic() < deadline:
        pipelines = gl("GET", f"/projects/{remote}/pipelines", params={"sha": sha})
        if pipelines:
            pipeline = gl("GET", f"/projects/{remote}/pipelines/{pipelines[0]['id']}")
            if pipeline["status"] in {"success", "failed", "canceled", "skipped"}:
                return pipeline
        time.sleep(2)
    raise RuntimeError("Real GitLab pipeline timeout")


def commit(branch, message, files):
    actions = []
    for name, content in files.items():
        found = http.get(
            base + f"/api/v4/projects/{remote}/repository/files/" + quote(name, safe=""),
            params={"ref": branch},
            timeout=20,
        )
        if found.status_code not in {200, 404}:
            raise RuntimeError("Repository lookup failed")
        actions.append(
            {
                "action": "update" if found.status_code == 200 else "create",
                "file_path": name,
                "content": content,
            }
        )
    return gl(
        "POST",
        f"/projects/{remote}/repository/commits",
        json={"branch": branch, "commit_message": message, "actions": actions},
    )


def variable(name, value, masked=False):
    path = f"/projects/{remote}/variables"
    values = {"value": value, "protected": True, "masked": masked, "raw": True}
    found = http.get(base + "/api/v4" + path + "/" + name, timeout=20)
    if found.status_code == 200:
        gl("PUT", path + "/" + name, json=values)
    elif found.status_code == 404:
        gl("POST", path, json={"key": name, **values})
    else:
        raise RuntimeError("GitLab variable lookup failed")


def configure_runner():
    runner = gl(
        "POST",
        "/user/runners",
        json={
            "runner_type": "project_type",
            "project_id": remote,
            "description": "AppSec local Docker acceptance",
            "tag_list": ["appsec-local"],
            "run_untagged": False,
            "access_level": "not_protected",
            "locked": True,
        },
    )
    secret["runner_token"] = runner["token"]
    private_json(PRIVATE / "secrets.json", secret)
    config = f'''concurrent = 2
check_interval = 1
[[runners]]
name = "AppSec local Docker acceptance"
url = "{base}"
token = "{runner["token"]}"
executor = "docker"
[runners.docker]
image = "{images["JOB_IMAGE"]}"
network_mode = "host"
privileged = false
memory = "1g"
cpus = "1"
volumes = ["/cache"]
'''
    p = PRIVATE / "runner/config.toml"
    p.write_text(config)
    p.chmod(0o600)
    subprocess.run([*COMPOSE, "--profile", "runner", "create", "runner"], check=True)
    subprocess.run(
        [*DOCKER, "cp", str(p), "appsec-gitlab-runner:/etc/gitlab-runner/config.toml"], check=True
    )
    subprocess.run([*COMPOSE, "--profile", "runner", "up", "-d", "runner"], check=True)
    return runner["id"]


def result_for(pipeline, expected):
    jobs = gl("GET", f"/projects/{remote}/pipelines/{pipeline['id']}/jobs")
    job = next(j for j in jobs if j["name"] == "appsec_gate")
    r = http.get(
        base + f"/api/v4/projects/{remote}/jobs/{job['id']}/artifacts/appsec-gate.json", timeout=30
    )
    if r.status_code != 200:
        raise RuntimeError(
            "CI gate artifact missing; pipeline " + str(pipeline["id"]) + " job " + str(job["id"])
        )
    data = r.json()
    assert data["status"] == expected, data["status"]
    assert data["context"]["pipeline_id"] == pipeline["id"]
    assert data["context"]["commit_sha"] == pipeline["sha"]
    assert data["context"]["remote_project_id"] == remote
    assert pipeline["status"] == ("success" if expected == "pass" else "failed")
    print(
        "GitLab pipeline "
        + str(pipeline["id"])
        + ": "
        + pipeline["status"]
        + " / gate "
        + expected,
        flush=True,
    )
    return {
        "pipeline_id": pipeline["id"],
        "job_id": job["id"],
        "sha": pipeline["sha"],
        "pipeline_status": pipeline["status"],
        **data,
    }


def main():
    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    sys.path.insert(0, str(ROOT / "apps/api"))
    import django

    django.setup()
    from core.models import CIToken, GateEvaluation

    runner_id = configure_runner()
    for name, value, masked in [
        ("APPSEC_API_URL", "http://127.0.0.1:18000", False),
        ("APPSEC_CI_LOCAL_HTTP", "1", False),
        ("APPSEC_CI_TIMEOUT", "300", False),
        ("APPSEC_CI_TOKEN", secret["ci_token"], True),
    ]:
        variable(name, value, masked)
    yaml = (
        (ROOT / "integrations/gitlab/appsec.gitlab-ci.yml")
        .read_text()
        .replace("  stage: test", "  tags: [appsec-local]\n  stage: test")
    )
    client = (ROOT / "integrations/gitlab/appsec_gate.py").read_text()
    vulnerable = commit(
        "main",
        "Acceptance: vulnerable push with mandatory gate job",
        {
            ".gitlab-ci.yml": yaml,
            "integrations/gitlab/appsec_gate.py": client,
            "demo.py": "eval(value)\n",
        },
    )
    results = {
        "real_gitlab_server": True,
        "version": state["version"],
        "edition": state["edition"],
        "instance_url": base,
        "project_id": state["project_id"],
        "remote_project_id": remote,
        "runner_id": runner_id,
    }
    results["vulnerable"] = result_for(wait_pipeline(vulnerable["id"]), "fail")
    clean = commit("main", "Acceptance: fix unsafe eval", {"demo.py": 'print("clean source")\n'})
    results["clean"] = result_for(wait_pipeline(clean["id"]), "pass")
    for case in ["vulnerable", "clean"]:
        gate = GateEvaluation.objects.get(id=results[case]["gate_id"])
        assert gate.inputs["ci_context"]["pipeline_id"] == results[case]["pipeline_id"]
        assert gate.inputs["source"]["commit_sha"] == results[case]["sha"]
        assert len(gate.inputs["jobs"]) == 4
        assert all(
            j["status"] == "succeeded" and j["coverage"] == "complete" for j in gate.inputs["jobs"]
        )
    context = results["clean"]["context"]
    results["rejected_contexts"] = {}
    for name, change in [
        ("sha", {"commit_sha": "a" * 40}),
        ("project", {"remote_project_id": remote + 999}),
        ("instance", {"instance_url": "https://foreign.invalid"}),
        ("mr", {"source": "merge_request_event"}),
        ("policy", {"policy": {}}),
    ]:
        response = ci("POST", "/ci/checks", {**context, **change})
        assert response.status_code == 400, (name, response.status_code)
        results["rejected_contexts"][name] = response.status_code
    # Repeat exact context must use the same saved check/gate, not select latest run.
    replay = ci("POST", "/ci/checks", context)
    assert replay.status_code == 200 and replay.json()["id"] == results["clean"]["id"]
    assert replay.json()["gate_id"] == results["clean"]["gate_id"]
    results["idempotency"] = True
    token = CIToken.objects.get(
        token_sha256=__import__("hashlib").sha256(secret["ci_token"].encode()).hexdigest()
    )
    from django.utils import timezone

    token.revoked_at = timezone.now()
    token.save(update_fields=["revoked_at"])
    assert ci("GET", "/ci/checks/" + results["clean"]["id"]).status_code == 401
    results["ci_revocation_http"] = 401
    # Issue the replacement via the same authorized service implementation, then update GitLab variable.
    from core.ci import Tokens
    from django.contrib.auth import get_user_model
    from rest_framework.test import APIRequestFactory, force_authenticate

    request = APIRequestFactory().post(
        "/", {"name": "GitLab real acceptance active"}, format="json"
    )
    force_authenticate(request, user=get_user_model().objects.get(username="owner"))
    issued = Tokens.as_view()(request, id=state["project_id"])
    assert issued.status_code == 201
    secret["ci_token"] = issued.data["token"]
    private_json(PRIVATE / "secrets.json", secret)
    variable("APPSEC_CI_TOKEN", secret["ci_token"], True)
    results["replacement_token_ready"] = True
    private_json(ROOT / ".local/evidence/gitlab-selfhosted.json", results)
    print(
        "Real GitLab acceptance evidence saved; active replacement CI credential configured",
        flush=True,
    )


if __name__ == "__main__":
    main()
