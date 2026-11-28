"""Real macOS sandboxed Swift extraction/query acceptance."""

import hashlib
import io
import json
import os
import subprocess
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

    source = {"Demo.swift": b"public func answer() -> Int { return 42 }\n"}

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as output:
        for name, content in source.items():
            output.writestr(name, content)
    raw = archive.getvalue()

    @contextmanager
    def fixture_storage(key, limit):
        assert key == "fixture-swift-source" and len(raw) < limit
        yield io.BytesIO(raw)

    runtime.seekable = fixture_storage
    job = SimpleNamespace(
        id=uuid.uuid4(),
        snapshot=SimpleNamespace(
            manifest=[{"path": name, "bytes": len(content)} for name, content in source.items()],
            object_key="fixture-swift-source",
            archive_sha256=hashlib.sha256(raw).hexdigest(),
        ),
        profile={"id": "codeql-multilang-security-and-quality"},
    )
    assert runtime.languages_for(job.snapshot.manifest) == ["swift"]
    from services.codeql.swift import scan_swift

    try:
        report = scan_swift(job, ROOT / ".local/codeql-single-user")
    except subprocess.CalledProcessError as error:
        diagnostic = ROOT / ".local/codeql-swift-diagnostic.log"
        diagnostic.write_bytes((error.stdout or b"") + (error.stderr or b""))
        diagnostic.chmod(0o600)
        raise
    (row,) = report["runs"]
    evidence = {
        "real_macos_sandbox": True,
        "category": row["automationDetails"]["id"],
        "version": row["tool"]["driver"]["semanticVersion"],
        "rules": len(row["tool"]["driver"].get("rules", [])),
        "findings": len(row["results"]),
        "successful": all(item["executionSuccessful"] for item in row["invocations"]),
    }
    assert evidence["successful"] and evidence["rules"] > 0
    output = ROOT / ".local/evidence/codeql-swift-runtime.json"
    output.write_text(json.dumps(evidence, indent=2))
    output.chmod(0o600)
    print("Real sandboxed Swift CodeQL extraction and query suite succeeded:", evidence)


if __name__ == "__main__":
    main()
