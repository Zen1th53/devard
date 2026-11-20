"""Run the operator's private CodeQL bundle on Python sources without executing the project."""

import hashlib
import json
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path

from core.archive import safe_path
from core.storage import MAX_SOURCE, seekable

IMAGE = "python@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df"
BUNDLE_SHA = "6f6d9d761cb558f0506acee422ea8f7e38e83d8c1010ad6e676e3bcd56471cca"
ANALYZE = """
set -eu
mkdir bundle source
tar -xzf bundle.tar.gz -C bundle
tar -xf source.tar -C source
bundle/codeql/codeql database create /tmp/db --language=python --build-mode=none --source-root=/tmp/source --threads=1
bundle/codeql/codeql database analyze /tmp/db codeql/python-queries:codeql-suites/python-code-scanning.qls --format=sarif-latest --output=/tmp/result.sarif --threads=1 --ram=2048
"""


def stage(snapshot, dest):
    allowed = {row["path"]: row for row in snapshot.manifest if row["path"].endswith(".py")}
    if not allowed:
        raise ValueError("В снимке нет файлов Python")
    with seekable(snapshot.object_key, MAX_SOURCE) as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != snapshot.archive_sha256:
            raise ValueError("Контрольная сумма снимка изменилась")
        stream.seek(0)
        with zipfile.ZipFile(stream) as source, tarfile.open(dest, "w") as archive:
            for entry in source.infolist():
                path = safe_path(entry.filename)
                row = allowed.pop(path, None)
                if row is None:
                    continue
                if entry.file_size != row["bytes"]:
                    raise ValueError("Размер исходника изменился")
                info = tarfile.TarInfo(path)
                info.size = entry.file_size
                info.mode = 0o444
                with source.open(entry) as data:
                    archive.addfile(info, data)
    if allowed:
        raise ValueError("Неполный снимок")


def scan(job, bundle, context):
    with bundle.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != BUNDLE_SHA:
            raise ValueError("Контрольная сумма CodeQL bundle не совпала")
    docker = ["docker", "--context", context]
    with tempfile.TemporaryDirectory(prefix="personal-codeql-") as tmp:
        source = Path(tmp) / "source.tar"
        stage(job.snapshot, source)
        name = "asoc-personal-codeql-" + job.id.hex
        subprocess.run(
            [
                *docker,
                "create",
                "--pull=never",
                "--name",
                name,
                "--platform",
                "linux/arm64",
                "--network",
                "none",
                "--cpus",
                "2",
                "--memory",
                "4g",
                "--pids-limit",
                "512",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--user",
                "65534:65534",
                "-w",
                "/tmp",
                "-e",
                "HOME=/tmp",
                IMAGE,
                "timeout",
                "600",
                "sh",
                "-c",
                ANALYZE,
            ],
            check=True,
            capture_output=True,
            timeout=30,
        )
        try:
            # Only these two input archives enter the container. Give its unprivileged UID read access.
            with tempfile.TemporaryFile() as staging:
                with tarfile.open(fileobj=staging, mode="w") as archive:
                    for path, filename in [(bundle, "bundle.tar.gz"), (source, "source.tar")]:
                        info = tarfile.TarInfo(filename)
                        info.mode = 0o444
                        info.size = path.stat().st_size
                        with path.open("rb") as data:
                            archive.addfile(info, data)
                staging.seek(0)
                subprocess.run(
                    [*docker, "cp", "-", name + ":/tmp"],
                    stdin=staging,
                    check=True,
                    capture_output=True,
                    timeout=120,
                )
            subprocess.run([*docker, "start", name], check=True, capture_output=True, timeout=30)
            code = subprocess.check_output([*docker, "wait", name], timeout=630).strip()
            if code != b"0":
                raise ValueError("CodeQL завершился с ошибкой")
            result = Path(tmp) / "result.sarif"
            subprocess.run(
                [*docker, "cp", name + ":/tmp/result.sarif", str(result)],
                check=True,
                capture_output=True,
                timeout=30,
            )
            if result.stat().st_size > 8 * 1024 * 1024:
                raise ValueError("Отчёт превышает 8 МиБ")
            report = json.loads(result.read_bytes())
            runs = report.get("runs", [])
            if (
                report.get("version") != "2.1.0"
                or len(runs) != 1
                or runs[0]["tool"]["driver"]["name"] != "CodeQL"
                or not isinstance(runs[0].get("results"), list)
                or not runs[0].get("invocations")
                or any(i.get("executionSuccessful") is not True for i in runs[0]["invocations"])
            ):
                raise ValueError("CodeQL вернул неполный SARIF")
            return report
        finally:
            subprocess.run([*docker, "rm", "-fv", name], capture_output=True, timeout=30)
