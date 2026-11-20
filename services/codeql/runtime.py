"""Run the operator's private CodeQL bundle on repository sources without executing the project."""

import hashlib
import json
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path

from core.archive import safe_path
from core.storage import MAX_REPORT, MAX_SOURCE, seekable

from .languages import TOOLS, include_source, languages_for, uncovered_languages

IMAGE = "python@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df"
BUNDLE_SHA = "6f6d9d761cb558f0506acee422ea8f7e38e83d8c1010ad6e676e3bcd56471cca"
ANALYZE = """
set -eu
mkdir bundle source
tar -xzf bundle.tar.gz -C bundle
tar -xf source.tar -C source
export PATH="/tmp/node/bin:/tmp/go/bin:/tmp/dotnet:$PATH"
export CODEQL_EXTRACTOR_GO_BUILD_TRACING=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0
export CODEQL_EXTRACTOR_GO_OPTION_EXTRACT_TESTS=true CODEQL_EXTRACTOR_GO_OPTION_EXTRACT_VENDOR_DIRS=true
export GOPATH=/tmp/go-workspace
export DOTNET_ROOT=/tmp/dotnet DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 DOTNET_CLI_TELEMETRY_OPTOUT=1
for language do
    case "$language" in
        javascript)
            mkdir -p node/bin
            python -I -c 'import tarfile,shutil; a=tarfile.open("javascript.tool"); shutil.copyfileobj(a.extractfile("node-v22.23.3-linux-arm64/bin/node"),open("node/bin/node","wb"))'
            chmod 755 node/bin/node ;;
        go) tar -xzf go.tool ;;
        csharp) mkdir dotnet; tar -xzf csharp.tool -C dotnet ;;
    esac
    mode=--build-mode=none
    if [ "$language" = go ]; then mode=; fi
    bundle/codeql/codeql database create /tmp/db --language="$language" $mode --source-root=/tmp/source --threads=2
    suite="$language-$CODEQL_SUITE.qls"
    bundle/codeql/codeql database analyze /tmp/db "codeql/$language-queries:codeql-suites/$suite" --format=sarif-latest --sarif-category="$language" --output="/tmp/$language.sarif" --threads=2 --ram=2048
    rm -rf /tmp/db
done
python -I - "$@" <<'MERGE'
import json, pathlib, sys
runs = []
files = [pathlib.Path("/tmp", lang + ".sarif") for lang in sys.argv[1:]]
if sum(f.stat().st_size for f in files) > 20 * 1024 * 1024:
    raise ValueError("Combined SARIF exceeds limit")
for f in files:
    report = json.loads(f.read_bytes())
    run, = report["runs"]
    runs.append(run)
pathlib.Path("/tmp/result.sarif").write_text(json.dumps({"version":"2.1.0","runs":runs}, separators=(",",":")))
MERGE
"""


def stage(snapshot, dest, languages=None):
    if languages is None:
        languages = languages_for(snapshot.manifest)
    allowed = {
        row["path"]: row for row in snapshot.manifest if include_source(row["path"], languages)
    }
    if not languages:
        raise ValueError("В снимке нет поддерживаемых CodeQL исходников")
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
        profile = getattr(job, "profile", {})
        legacy = profile.get("parser_version") == "codeql-sarif-v1"
        suite = "security-and-quality"
        if legacy:
            suite = "code-scanning"
        elif profile.get("id") == "codeql-multilang-security-extended":
            suite = "security-extended"
        languages = ["python"] if legacy else languages_for(job.snapshot.manifest)
        stage(job.snapshot, source, languages)
        inputs = [(bundle, "bundle.tar.gz"), (source, "source.tar")]
        for lang in languages:
            if lang in TOOLS:
                filename, algorithm, digest = TOOLS[lang]
                path = bundle.parent / filename
                with path.open("rb") as stream:
                    if hashlib.file_digest(stream, algorithm).hexdigest() != digest:
                        raise ValueError("Недостоверный архив инструментария " + lang)
                inputs.append((path, lang + ".tool"))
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
                "-e",
                "CODEQL_SUITE=" + suite,
                IMAGE,
                "timeout",
                "600",
                "sh",
                "-c",
                ANALYZE,
                "scan",
                *languages,
            ],
            check=True,
            capture_output=True,
            timeout=30,
        )
        try:
            # All staged inputs are readable by the unprivileged container UID.
            with tempfile.TemporaryFile() as staging:
                with tarfile.open(fileobj=staging, mode="w") as archive:
                    for path, filename in inputs:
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
            if result.stat().st_size > MAX_REPORT:
                raise ValueError("Отчёт превышает 20 МиБ")
            report = json.loads(result.read_bytes())
            runs = report.get("runs", [])
            if (
                report.get("version") != "2.1.0"
                or len(runs) != len(languages)
                or {r.get("automationDetails", {}).get("id") for r in runs}
                != {lang + "/" for lang in languages}
                or any(
                    r["tool"]["driver"]["name"] != "CodeQL"
                    or r["tool"]["driver"].get("semanticVersion") != "2.27.5"
                    or not isinstance(r.get("results"), list)
                    or not r.get("invocations")
                    or any(i.get("executionSuccessful") is not True for i in r["invocations"])
                    for r in runs
                )
            ):
                raise ValueError("CodeQL вернул неполный SARIF")
            uncovered = uncovered_languages(job.snapshot.manifest)
            if uncovered:
                report["properties"] = {"asocUncoveredLanguages": uncovered}
            return report
        finally:
            subprocess.run([*docker, "rm", "-fv", name], capture_output=True, timeout=30)
