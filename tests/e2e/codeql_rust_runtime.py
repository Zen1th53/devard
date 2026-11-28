"""Real isolated Rust extraction/query acceptance using a source-only Cargo fixture."""

import hashlib
import io
import json
import os
import sys
import uuid
import zipfile
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "apps/api")]
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")


def main():
    from services.codeql import runtime

    source = {
        "Cargo.toml": b'[package]\nname="asoc-rust-acceptance"\nversion="0.1.0"\nedition="2021"\n',
        "src/lib.rs": b'pub fn run(argument: &str) {\n    let _ = std::process::Command::new("sh").arg("-c").arg(argument).status();\n}\n',
    }

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as output:
        for name, content in source.items():
            output.writestr(name, content)
    raw = archive.getvalue()

    @contextmanager
    def fixture_storage(key, limit):
        assert key == "fixture-rust-source" and len(raw) < limit
        yield io.BytesIO(raw)

    runtime.seekable = fixture_storage
    job = SimpleNamespace(
        id=uuid.uuid4(),
        snapshot=SimpleNamespace(
            manifest=[{"path": name, "bytes": len(content)} for name, content in source.items()],
            object_key="fixture-rust-source",
            archive_sha256=hashlib.sha256(raw).hexdigest(),
        ),
        profile={"id": "codeql-multilang-security-and-quality"},
    )
    assert runtime.languages_for(job.snapshot.manifest) == ["rust"]
    original = runtime.subprocess.check_output

    def checked(args, **kwargs):
        result = original(args, **kwargs)
        if "wait" in args and result.strip() != b"0":
            log = original(args[:3] + ["logs", args[-1]], stderr=runtime.subprocess.STDOUT)
            destination = ROOT / ".local/codeql-rust-diagnostic.log"
            destination.write_bytes(log)
            destination.chmod(0o600)
        return result

    runtime.subprocess.check_output = checked
    report = runtime.scan(
        job, ROOT / ".local/codeql-single-user/bundle.tar.gz", "colima-appsec-gitlab"
    )
    (row,) = report["runs"]
    evidence = {
        "real_docker": True,
        "category": row["automationDetails"]["id"],
        "version": row["tool"]["driver"]["semanticVersion"],
        "rules": len(row["tool"]["driver"].get("rules", [])),
        "findings": len(row["results"]),
        "successful": all(item["executionSuccessful"] for item in row["invocations"]),
    }
    assert evidence["successful"] and evidence["rules"] > 0
    output = ROOT / ".local/evidence/codeql-rust-runtime.json"
    output.write_text(json.dumps(evidence, indent=2))
    output.chmod(0o600)
    print("Real Rust CodeQL extraction and query suite succeeded:", evidence)


if __name__ == "__main__":
    main()
