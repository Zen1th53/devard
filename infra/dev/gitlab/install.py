"""Install an isolated local GitLab CE Docker stand. No global Docker context switch."""

import argparse
import json
import os
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PRIVATE = ROOT / ".local/gitlab-selfhosted"
CONTEXT = "colima-appsec-gitlab"
DOCKER = ["docker", "--context", CONTEXT]
COMPOSE = [
    "docker-compose",
    "--context",
    CONTEXT,
    "--project-name",
    "appsec-gitlab",
    "--env-file",
    str(PRIVATE / "images.env"),
    "-f",
    str(Path(__file__).with_name("compose.yaml")),
]


def command(args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def private_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as output:
        json.dump(data, output, indent=2)
    path.chmod(0o600)


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--host-download", action="store_true")
    options = args.parse_args()
    PRIVATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    saved = PRIVATE / "images.json"
    images = json.loads(saved.read_text()) if saved.exists() else {}
    for key, name in [
        ("GITLAB_IMAGE", "gitlab/gitlab-ce"),
        ("RUNNER_IMAGE", "gitlab/gitlab-runner"),
        ("JOB_IMAGE", "python"),
    ]:
        tag = images.get(key) or name + (":3.12-alpine" if name == "python" else ":latest")
        present = subprocess.run(
            [*DOCKER, "image", "inspect", tag],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        if present.returncode:
            if options.host_download:
                from host_pull import pull

                tag = pull(
                    name,
                    tag.split("@", 1)[1]
                    if "@" in tag
                    else ("3.12-alpine" if name == "python" else "latest"),
                )
            else:
                command([*DOCKER, "pull", tag])
            metadata = json.loads(
                command([*DOCKER, "image", "inspect", tag], stdout=subprocess.PIPE).stdout
            )[0]
        else:
            metadata = json.loads(present.stdout)[0]
        if metadata["Architecture"] != "arm64":
            raise SystemExit("Expected native ARM64 image")
        images[key] = metadata["RepoDigests"][0]
    runner = PRIVATE / "runner"
    runner.mkdir(mode=0o700, exist_ok=True)
    (PRIVATE / "images.env").write_text(
        "\n".join(f"{key}={value}" for key, value in images.items())
        + "\nRUNNER_CONFIG="
        + str(runner)
        + "\n"
    )
    private_json(PRIVATE / "images.json", images)
    command([*COMPOSE, "up", "-d", "gitlab"])
    print(
        "GitLab container started; waiting for Rails readiness (first boot takes several minutes)",
        flush=True,
    )
    deadline = time.monotonic() + 900
    while time.monotonic() < deadline:
        result = subprocess.run(
            [
                *DOCKER,
                "exec",
                "appsec-gitlab",
                "curl",
                "--silent",
                "--fail",
                "http://127.0.0.1:8929/-/readiness",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        if result.returncode == 0:
            print("GitLab Rails readiness passed", flush=True)
            return
        time.sleep(5)
    raise SystemExit("GitLab readiness timeout; persistent volumes retained")


if __name__ == "__main__":
    main()
