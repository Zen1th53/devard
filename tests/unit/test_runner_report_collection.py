import os
import subprocess
import sys

from services.runner.runtime import READ_REPORT


def read_report(path, limit=16):
    return subprocess.run(
        [sys.executable, "-c", READ_REPORT, str(path), str(limit)],
        capture_output=True,
        timeout=5,
    )


def test_report_collection_accepts_bounded_regular_file(tmp_path):
    path = tmp_path / "report.json"
    path.write_bytes(b'{"results":[]}')
    result = read_report(path)
    assert result.returncode == 0
    assert result.stdout == path.read_bytes()


def test_report_collection_rejects_symlink_large_file_and_fifo(tmp_path):
    path = tmp_path / "report.json"
    path.write_bytes(b"sensitive content outside allowed size")
    link = tmp_path / "link"
    link.symlink_to(path)
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    for invalid in (path, link, fifo):
        result = read_report(invalid)
        assert result.returncode != 0
        assert result.stdout == b""
