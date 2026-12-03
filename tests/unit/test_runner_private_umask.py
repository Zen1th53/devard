import io
import os
import zipfile

from services.runner.runtime import prepare


def test_staged_input_is_readable_with_private_service_umask(tmp_path):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr("nested/deeper/demo.py", "print(1)\n")
    archive = tmp_path / "source.zip"
    archive.write_bytes(data.getvalue())
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    previous = os.umask(0o077)
    try:
        prepare(archive, workspace, "semgrep")
    finally:
        os.umask(previous)
    for name in ["input", "input/nested", "input/nested/deeper"]:
        assert (workspace / name).stat().st_mode & 0o777 == 0o755
    for name in ["input/nested/deeper/demo.py", "input/.semgrepignore"]:
        assert (workspace / name).stat().st_mode & 0o777 == 0o444
