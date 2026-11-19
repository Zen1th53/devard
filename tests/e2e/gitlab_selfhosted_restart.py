"""Restart actual GitLab and AppSec, then verify saved repository/pipeline/gate identities."""

import json
import subprocess
import sys
import time
from datetime import datetime, timezone

import requests
from gitlab_selfhosted_runtime import DOCKER, ROOT, ci, gl, private_json, remote, state


def wait_ready(url):
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            if requests.get(url, timeout=3).status_code == 200:
                return
        except requests.RequestException:
            pass
        time.sleep(1)
    raise RuntimeError("AppSec readiness timeout")


def main():
    path = ROOT / ".local/evidence/gitlab-selfhosted.json"
    evidence = json.loads(path.read_text())
    saved = evidence["final_clean"]
    subprocess.run([*DOCKER, "restart", "appsec-gitlab"], check=True, stdout=subprocess.DEVNULL)
    unavailable = ci("GET", "/ci/checks/" + saved["id"])
    assert unavailable.status_code == 503
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        ready = subprocess.run(
            [
                *DOCKER,
                "exec",
                "appsec-gitlab",
                "curl",
                "--silent",
                "--fail",
                "http://127.0.0.1:8929/-/readiness",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if ready.returncode == 0:
            break
        time.sleep(2)
    else:
        raise RuntimeError("GitLab restart readiness timeout")
    version = gl("GET", "/version")
    assert version["version"] == state["version"]
    branch = gl("GET", f"/projects/{remote}/repository/branches/main")
    assert branch["commit"]["id"] == saved["sha"]
    pipeline = gl("GET", f"/projects/{remote}/pipelines/{saved['pipeline_id']}")
    assert pipeline["status"] == "success"
    subprocess.run([sys.executable, str(ROOT / "infra/dev/restart_control_plane.py")], check=True)
    wait_ready("http://127.0.0.1:8000/health/ready")
    response = ci("GET", "/ci/checks/" + saved["id"])
    assert response.status_code == 200
    result = response.json()
    assert result["status"] == "pass" and result["gate_id"] == saved["gate_id"]
    assert (
        result["policy_sha256"] == saved["policy_sha256"] and result["context"] == saved["context"]
    )
    evidence["restart"] = {
        "gitlab_restarted": True,
        "appsec_restarted": True,
        "during_gitlab_outage_http": 503,
        "repository_sha_preserved": True,
        "pipeline_preserved": True,
        "same_gate_preserved": True,
        "verified_at": datetime.now(timezone.utc).isoformat(),
    }
    evidence["images"] = json.loads((ROOT / ".local/gitlab-selfhosted/images.json").read_text())
    private_json(path, evidence)
    print(
        "Real GitLab/AppSec restart passed; source, pipeline and identical saved pass preserved",
        flush=True,
    )


if __name__ == "__main__":
    main()
