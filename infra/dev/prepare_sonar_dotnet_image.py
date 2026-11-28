"""Reproduce the native ARM64 SonarScanner.NET fixture image from cached pinned inputs."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = "sonarqube@sha256:65541accbdb92e27fe770fc6ba99988a3dd5a0c71ffafd67f88abfad366996fa"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--register-local",
        action="store_true",
        help="Bind this pinned image to the existing local Sonar project and worker only",
    )
    args = parser.parse_args()
    sdk = ROOT / ".local/codeql-single-user/dotnet-sdk-8.0.428-linux-arm64.tar.gz"
    scanner = ROOT / ".local/sonar-dotnet-build/scanner"
    if (
        not sdk.is_file()
        or not (scanner / "tools/netcoreapp3.1/any/SonarScanner.MSBuild.dll").is_file()
    ):
        raise SystemExit("Cached .NET SDK 8.0.428 ARM64 and SonarScanner.NET 10.4.1 are required")
    folder = ROOT / ".local/sonar-dotnet-native-build"
    folder.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(sdk, folder / "dotnet.tar.gz")
    shutil.copytree(scanner, folder / "scanner", dirs_exist_ok=True)
    (folder / "Dockerfile").write_text(
        """FROM """
        + BASE
        + """
USER root
COPY dotnet.tar.gz /tmp/dotnet.tar.gz
RUN mkdir -p /opt/dotnet && tar -xzf /tmp/dotnet.tar.gz -C /opt/dotnet && rm /tmp/dotnet.tar.gz
COPY scanner /opt/sonar-dotnet
RUN chmod +x /opt/sonar-dotnet/tools/netcoreapp3.1/any/sonar-scanner-*/bin/sonar-scanner
ENV DOTNET_ROLL_FORWARD=LatestMajor DOTNET_ROOT=/opt/dotnet DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 DOTNET_CLI_TELEMETRY_OPTOUT=1
USER 1000:1000
"""
    )
    env = {**os.environ, "DOCKER_CONTEXT": "colima-appsec-gitlab"}
    subprocess.run(
        [
            "docker",
            "build",
            "--network",
            "none",
            "--pull=false",
            "--platform",
            "linux/arm64",
            "-t",
            "asoc/sonar-dotnet:10.4.1-native",
            str(folder),
        ],
        env=env,
        check=True,
    )
    image = json.loads(
        subprocess.check_output(
            ["docker", "image", "inspect", "asoc/sonar-dotnet:10.4.1-native"], env=env
        )
    )[0]
    with sdk.open("rb") as stream:
        sdk_sha = hashlib.file_digest(stream, "sha256").hexdigest()
    package_hash = hashlib.sha256()
    for path in sorted(p for p in scanner.rglob("*") if p.is_file()):
        package_hash.update(
            str(path.relative_to(scanner)).encode()
            + b"\x00"
            + hashlib.sha256(path.read_bytes()).digest()
        )
    data = {
        "image_id": image["Id"],
        "platform": "linux/arm64",
        "base_image": BASE,
        "sdk_archive_sha256": sdk_sha,
        "scanner_tree_sha256": package_hash.hexdigest(),
        "sdk_version": "8.0.428",
        "scanner_version": "10.4.1",
    }
    (folder / "manifest.json").write_text(json.dumps(data, indent=2))
    if args.register_local:
        worker_path = ROOT / ".local/sonar-demo/worker.json"
        binding_path = ROOT / ".local/sonar.json"
        worker = json.loads(worker_path.read_text())
        config = json.loads(binding_path.read_text())
        binding = config["projects"][worker["project_id"]]
        if binding["submission"]["server_ref"] != worker["server_ref"]:
            raise SystemExit("Local project and worker binding mismatch")
        worker["dotnet_image"] = image["Id"]
        binding["submission"]["dotnet_image"] = image["Id"]
        for path, value in [(worker_path, worker), (binding_path, config)]:
            temporary = path.with_suffix(".tmp")
            with os.fdopen(
                os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w"
            ) as output:
                json.dump(value, output, indent=2)
            os.replace(temporary, path)
            path.chmod(0o600)
        data["registered_project_id"] = worker["project_id"]
        (folder / "manifest.json").write_text(json.dumps(data, indent=2))
    print(json.dumps(data))


if __name__ == "__main__":
    main()
