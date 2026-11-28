"""Swift CodeQL on macOS, in a per-job OS sandbox with no network or user-home access."""

import hashlib
import json
import platform
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

import zstandard

from .build_options import validate

ARCHIVE = "codeql-bundle-swift-osx64.tar.zst"
DIGEST = "8d383b7476c085024346f321c96e99089ad5b4721f978bdf448d015ed1b8b4a0"


def check_host():
    if platform.system() != "Darwin" or not shutil.which("sandbox-exec"):
        raise ValueError("Swift requires a registered macOS CodeQL worker")
    # CodeQL manual tracing requires Intel-compatible system binaries. macOS 27
    # no longer supplies them; Swift has no build-mode=none fallback.
    version = platform.mac_ver()[0]
    if version and int(version.split(".")[0]) >= 27:
        raise ValueError(
            "Swift CodeQL requires a macOS 15/26 worker with Xcode <27; macOS 27 build tracing is unsupported"
        )


def scan_swift(job, tools):
    from .runtime import stage

    check_host()
    bundle = tools / ARCHIVE
    with bundle.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != DIGEST:
            raise ValueError("Swift CodeQL bundle checksum mismatch")
    build = getattr(job, "profile", {}).get("build", {})
    validate({"codeql": build})
    with tempfile.TemporaryDirectory(prefix="asoc-swift-") as directory:
        root = Path(directory).resolve()
        stage(job.snapshot, root / "source.tar", ["swift"], full=True)
        source = root / "source"
        source.mkdir()
        with tarfile.open(root / "source.tar") as archive:
            archive.extractall(source, filter="data")
        # macOS tar delegates .zst to a separately installed executable. Stream the
        # verified bundle through the pinned Python dependency instead.
        with bundle.open("rb") as compressed:
            with zstandard.ZstdDecompressor().stream_reader(compressed) as decoded:
                with tarfile.open(fileobj=decoded, mode="r|") as archive:
                    archive.extractall(root, filter="data")
        codeql = root / "codeql/codeql"
        developer = subprocess.check_output(["xcode-select", "-p"], text=True).strip()
        # Codesigning/xcrun read only system toolchains. No access to the user's SSH, browser or Git credentials.
        readable = [
            "/System",
            "/usr",
            "/bin",
            "/sbin",
            "/Library/Developer",
            "/Library/Apple",
            "/Library/Preferences",
            "/private/etc",
            "/dev",
            developer,
            str(root),
        ]
        policy = (
            '(version 1)(deny default)(allow process*)(allow sysctl-read)(allow mach-lookup)(allow file-read-metadata)(allow file-read* (literal "/") '
            + " ".join("(subpath " + json.dumps(p) + ")" for p in readable)
            + ")(allow file-write* (subpath "
            + json.dumps(str(root))
            + ') (literal "/dev/null"))(allow system-socket)'
        )
        policy_file = root / "sandbox.sb"
        policy_file.write_text(policy)
        env = {
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "HOME": str(root),
            "TMPDIR": str(root),
            "DEVELOPER_DIR": developer,
            "CODEQL_ALLOW_INSTALLATION_ANYWHERE": "true",
        }
        config = build.get("commands", {}).get("swift")
        if config:
            cwd = (source / config["cwd"]).resolve()
            if not cwd.is_relative_to(source):
                raise ValueError("Invalid Swift build cwd")
            argv = config["argv"]
        elif (source / "Package.swift").exists():
            cwd, argv = (
                source,
                ["swift", "build", "--arch", "arm64", "--disable-sandbox", "--skip-update"],
            )
        else:
            cwd = source
            argv = [
                "swiftc",
                "-emit-library",
                *[str(p) for p in source.rglob("*.swift")],
                "-o",
                str(root / "libasoc.dylib"),
            ]
        # Script contains quoted arguments, never concatenated untrusted shell fragments.
        import shlex

        script = root / "build.sh"
        script.write_text("cd " + shlex.quote(str(cwd)) + "\nexec " + shlex.join(argv) + "\n")
        runner = ["sandbox-exec", "-f", str(policy_file), str(codeql)]
        subprocess.run(
            [
                *runner,
                "database",
                "create",
                str(root / "db"),
                "--language=swift",
                "--build-mode=manual",
                "--source-root=" + str(source),
                "--command=/bin/sh " + shlex.quote(str(script)),
                "--threads=2",
            ],
            env=env,
            cwd=root,
            check=True,
            capture_output=True,
            timeout=600,
        )
        output = root / "swift.sarif"
        subprocess.run(
            [
                *runner,
                "database",
                "analyze",
                str(root / "db"),
                "codeql/swift-queries:codeql-suites/swift-security-and-quality.qls",
                "--format=sarif-latest",
                "--sarif-category=swift",
                "--output=" + str(output),
                "--threads=2",
                "--ram=2048",
            ],
            env=env,
            cwd=root,
            check=True,
            capture_output=True,
            timeout=600,
        )
        if output.stat().st_size > 20 * 1024**2:
            raise ValueError("Swift SARIF too large")
        report = json.loads(output.read_bytes())
        rows = report.get("runs", [])
        if (
            len(rows) != 1
            or rows[0].get("automationDetails", {}).get("id") != "swift/"
            or rows[0]["tool"]["driver"].get("semanticVersion") != "2.27.5"
            or not rows[0].get("invocations")
            or any(i.get("executionSuccessful") is not True for i in rows[0]["invocations"])
        ):
            raise ValueError("Incomplete Swift CodeQL evidence")
        return report
