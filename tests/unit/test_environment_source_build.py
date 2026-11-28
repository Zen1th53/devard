import hashlib
import stat
import zipfile

import pytest

from services.dast.source_build import recipe, unpack, validate_profiles

PIN = "sha256:" + "a" * 64


def profile(**values):
    return validate_profiles([{"id": "offline", "stack": "auto", "base_image": PIN, **values}])[0]


def test_profiles_require_pinned_operator_base_and_explicit_custom_start():
    with pytest.raises(ValueError, match="build_profile_invalid"):
        profile(base_image="python:latest")
    with pytest.raises(ValueError, match="build_profile_invalid"):
        profile(stack="custom")
    with pytest.raises(ValueError, match="build_profile_invalid"):
        profile(workdir="../outside")
    assert profile(stack="custom", start_argv=["python3", "web.py"])["timeout_seconds"] == 300


def test_detect_exact_stack_and_reject_ambiguous_or_unknown(tmp_path):
    with pytest.raises(ValueError, match="build_stack_unsupported"):
        recipe(profile(), tmp_path, 8080)
    (tmp_path / "app.py").write_text("print('app')")
    assert recipe(profile(), tmp_path, 8080) == ("python", None, ["python3", "app.py"])
    (tmp_path / "package.json").write_text("{}")
    with pytest.raises(ValueError, match="build_stack_ambiguous"):
        recipe(profile(), tmp_path, 8080)
    assert recipe(profile(stack="node"), tmp_path, 8080)[2] == ["npm", "start", "--offline"]


def test_python_dependencies_are_offline_and_profile_commands_explicit(tmp_path):
    (tmp_path / "app.py").write_text("")
    (tmp_path / "requirements.txt").write_text("Flask==3.1.0")
    _, build, start = recipe(profile(), tmp_path, 8080)
    assert "--no-index" in build and "--find-links=wheels" in build
    custom = profile(build_argv=["python3", "prepare.py"], start_argv=["python3", "server.py"])
    assert recipe(custom, tmp_path, 8080)[1:] == (
        ["python3", "prepare.py"],
        ["python3", "server.py"],
    )


@pytest.mark.parametrize(
    "name", ["../escape", "/absolute", "C:/escape", "a\\escape", "a/../../escape"]
)
def test_archive_rejects_unsafe_paths(tmp_path, name):
    archive = tmp_path / "input.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr(name, "forbidden")
    with pytest.raises(ValueError, match="source_archive_invalid"):
        unpack(archive, tmp_path / "dest", hashlib.sha256(archive.read_bytes()).hexdigest())


def test_archive_rejects_symlink_and_digest_mismatch(tmp_path):
    archive = tmp_path / "input.zip"
    with zipfile.ZipFile(archive, "w") as z:
        info = zipfile.ZipInfo("link")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        z.writestr(info, "/etc/passwd")
    with pytest.raises(ValueError, match="source_digest_mismatch"):
        unpack(archive, tmp_path / "dest", "b" * 64)
    with pytest.raises(ValueError, match="source_archive_invalid"):
        unpack(archive, tmp_path / "dest", hashlib.sha256(archive.read_bytes()).hexdigest())
