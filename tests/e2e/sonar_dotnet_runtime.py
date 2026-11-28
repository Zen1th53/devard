"""Run the real isolated SonarScanner.NET executor against an owned fixture project."""

import hashlib
import json
import os
import secrets
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))


def main():
    os.chdir(ROOT)
    os.environ["DOCKER_CONTEXT"] = "colima-appsec-gitlab"
    from infra.dev.sonar_demo import basic, sonar
    from services.sonar import __main__ as worker

    folder = ROOT / ".local/sonar-dotnet-fixture"
    folder.mkdir(mode=0o700, exist_ok=True)
    cfg = json.loads((ROOT / ".local/sonar-demo/worker.json").read_text())
    admin = json.loads((ROOT / ".local/sonar-demo/admin.json").read_text())
    image = json.loads(
        worker.docker(
            "image",
            "inspect",
            os.environ.get("ASOC_SONAR_DOTNET_IMAGE", "asoc/sonar-dotnet:10.4.1-native"),
        )
    )[0]
    pinned = image["Id"]
    key = "asoc-dotnet-fixture-" + secrets.token_hex(5)
    authorization = basic(admin["login"], admin["password"])
    sonar(
        "/api/projects/create",
        authorization,
        {
            "name": "Owned ASOC .NET runtime fixture",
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
    cfg.update(project_key=key, analysis_token=token, dotnet_image=pinned)
    source = folder / "source"
    source.mkdir(exist_ok=True)
    (source / "Fixture.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings></PropertyGroup></Project>'
    )
    (source / "NuGet.Config").write_text(
        "<configuration><packageSources><clear /></packageSources></configuration>"
    )
    (source / "InsecureHash.cs").write_text(
        "using System.Security.Cryptography;\nusing System.Text;\npublic static class InsecureHash {\n public static string Hash(string value) {\n  using var algorithm = MD5.Create();\n  return Convert.ToHexString(algorithm.ComputeHash(Encoding.UTF8.GetBytes(value)));\n }\n}\n"
    )
    job = {
        "id": str(uuid.uuid4()),
        "image": pinned,
        "project_id": cfg["project_id"],
        "server_ref": cfg["server_ref"],
        "report_origin": cfg["report_origin"],
        "project_key": key,
        "commit_sha": hashlib.sha1(b"owned-dotnet-runtime-fixture").hexdigest(),
        "profile": "dotnet-build-v1",
        "deadline": (datetime.now(timezone.utc) + timedelta(minutes=8)).isoformat(),
    }
    original = worker.docker

    def capture(*args, **kwargs):
        result = original(*args, **kwargs)
        if args[:1] == ("exec",) and result.strip() in {b"failed", b"ready"}:
            raw = original("exec", args[1], "head", "-c", "262144", "/tmp/scanner.log").decode(
                errors="replace"
            )
            (folder / "scanner.log").write_text(raw.replace(token, "[REDACTED]"))
            (folder / "scanner.log").chmod(0o600)
        return result

    worker.docker = capture
    task = worker.scanner(cfg, job, source, lambda: None)
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        ce = sonar("/api/ce/task?" + urlencode({"id": task}), authorization)["task"]
        if ce["status"] in {"SUCCESS", "FAILED", "CANCELED"}:
            break
        time.sleep(1)
    assert ce["status"] == "SUCCESS", ce["status"]
    issues = sonar("/api/issues/search?" + urlencode({"componentKeys": key}), authorization)
    metrics = sonar(
        "/api/measures/component?"
        + urlencode(
            {"component": key, "metricKeys": "security_hotspots,ncloc,bugs,vulnerabilities"}
        ),
        authorization,
    )["component"]["measures"]
    measurements = {m["metric"]: int(m["value"]) for m in metrics}
    evidence = {
        "scanner": "SonarScanner.NET",
        "profile": job["profile"],
        "sdk": "8.0.428",
        "scanner_version": "10.4.1",
        "image_id": pinned,
        "project_key": key,
        "ce_task_id": task,
        "analysis_id": ce["analysisId"],
        "compute_engine_status": ce["status"],
        "issues": issues.get("total", 0),
        "measures": measurements,
        "source_files": ["Fixture.csproj", "InsecureHash.cs", "NuGet.Config"],
        "source_kind": "owned minimal C# fixture; no package network",
        "real_executor": True,
        "acceptance_scope": "real executor and Sonar CE; API scheduling separately covered by integration tests",
        "full_ci_pipeline_acceptance": False,
    }
    dest = ROOT / ".local/evidence/sonar-dotnet-runtime.json"
    dest.write_text(json.dumps(evidence, indent=2))
    print(json.dumps(evidence))


if __name__ == "__main__":
    main()
