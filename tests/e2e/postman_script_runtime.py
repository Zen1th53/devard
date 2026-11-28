"""Exercise the prepared Linux JavaScript engine inside an actual isolated container."""

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))


def main():
    from services.dast.script_runtime import stage

    docker = ["docker", "--context", "colima-appsec-gitlab"]
    image = subprocess.check_output(
        docker + ["image", "inspect", "python:3.12-slim-bookworm", "--format", "{{.Id}}"], text=True
    ).strip()
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        work.chmod(0o755)
        assert stage(work)
        shutil.copyfile(ROOT / "services/dast/postman_scripts.py", work / "postman_scripts.py")
        (work / "check.py").write_text("""from postman_scripts import run
assert run(['pm.environment.set("id", pm.response.json().id);'], {}, {"status":200,"headers":[],"body":'{"id":42}'}) == {"id":42}
for code in ['while(true){}', 'require("fs")', 'fetch("https://example.test")']:
    try: run([code], {})
    except ValueError: pass
    else: raise AssertionError("script escaped restrictions")
print("runtime PASS")
""")
        name = subprocess.check_output(
            docker
            + [
                "create",
                "--network=none",
                "--user",
                "65532:65532",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                image,
                "python",
                "/runtime/check.py",
            ],
            text=True,
        ).strip()
        try:
            subprocess.run(docker + ["cp", str(work), name + ":/runtime"], check=True)
            output = subprocess.check_output(docker + ["start", "-a", name], timeout=30, text=True)
            assert output.strip() == "runtime PASS", output
            assert (
                subprocess.check_output(
                    docker + ["inspect", "--format", "{{.State.ExitCode}}", name], text=True
                ).strip()
                == "0"
            )
        finally:
            subprocess.run(docker + ["rm", "-f", name], capture_output=True)
    evidence = {
        "real_docker": True,
        "image": image,
        "engine": "quickjs-ng 0.18.0.2",
        "response_extraction": True,
        "infinite_loop_rejected": True,
        "filesystem_and_network_apis_absent": True,
    }
    (ROOT / ".local/evidence/postman-script-runtime.json").write_text(
        json.dumps(evidence, indent=2)
    )
    print(json.dumps(evidence))


if __name__ == "__main__":
    main()
