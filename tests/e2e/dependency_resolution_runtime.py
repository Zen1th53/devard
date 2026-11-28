import json
import pathlib
import subprocess
import tempfile

root = pathlib.Path.cwd()
with tempfile.TemporaryDirectory() as temp:
    p = pathlib.Path(temp)
    p.chmod(0o755)
    for name in ["api", "shared", "core"]:
        d = p / name
        d.mkdir(mode=0o755)
        req = ""
        if name == "api":
            req = "require example.test/shared v0.0.0\nreplace example.test/shared => ../shared\nreplace example.test/core => ../core\n"
        if name == "shared":
            req = "require example.test/core v0.0.0\nreplace example.test/core => ../core\n"
        (d / "go.mod").write_text("module example.test/" + name + "\ngo 1.23\n" + req)
    image = subprocess.check_output(
        [
            "docker",
            "--context",
            "colima-appsec-gitlab",
            "image",
            "inspect",
            "python:3.12-slim-bookworm",
            "--format",
            "{{.Id}}",
        ],
        text=True,
    ).strip()
    docker = ["docker", "--context", "colima-appsec-gitlab"]
    args = docker + [
        "create",
        "--network=none",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--user",
        "65532:65532",
        "--tmpfs",
        "/tmp:rw,exec,size=1g",
        image,
        "sh",
        "-c",
        "tar -xzf /go.tar.gz -C /tmp && export PATH=/tmp/go/bin:$PATH HOME=/tmp GOMODCACHE=/tmp/mod GOCACHE=/tmp/cache GOTOOLCHAIN=local GOPROXY=off && python /resolver.py --root /src --output /tmp/result.json && cat /tmp/result.json",
    ]
    container = subprocess.check_output(args, text=True).strip()
    try:
        for src, dst in [
            (p, "/src"),
            (root / "integrations/gitlab/resolve_dependencies.py", "/resolver.py"),
            (root / ".local/codeql-single-user/go1.27.4.linux-arm64.tar.gz", "/go.tar.gz"),
        ]:
            subprocess.run(docker + ["cp", str(src), container + ":" + dst], check=True)
        result = json.loads(
            subprocess.check_output(docker + ["start", "-a", container], timeout=120)
        )
    finally:
        subprocess.run(docker + ["rm", "-f", container], capture_output=True)
    assert not result["diagnostics"], result["diagnostics"]
    assert len(result["documents"]) == 6
    evidence = {
        "real_docker": True,
        "network": "none",
        "modules": 3,
        "resolved_documents": 6,
        "producer": result["producer"],
        "image": image,
        "api_graph": result["documents"]["api/go-mod.graph"],
    }
    out = root / ".local/evidence/go-monorepo-resolution.json"
    out.write_text(json.dumps(evidence, indent=2))
    print(json.dumps(evidence))
