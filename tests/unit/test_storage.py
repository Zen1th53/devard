import pytest
from core.storage import LocalStorage, validate_key


def test_local_objects_are_immutable_and_conflict_does_not_delete_old_object(settings, tmp_path):
    settings.ARTIFACT_ROOT = tmp_path / "artifacts"
    source = tmp_path / "input"
    source.write_bytes(b"original")
    storage = LocalStorage()
    key = "reports/" + "a" * 32 + ".json"
    storage.put_file(key, source)
    source.write_bytes(b"replacement")
    with pytest.raises(FileExistsError):
        storage.put_file(key, source)
    with storage.open(key, 100) as stored:
        assert stored.read() == b"original"
    with pytest.raises(ValueError):
        storage.open(key, 3)


@pytest.mark.parametrize(
    "key",
    ["../secret", "reports/../secret", "snapshots/file.zip", "/reports/" + "a" * 32 + ".json"],
)
def test_server_keys_cannot_reference_host_paths(key):
    with pytest.raises(ValueError):
        validate_key(key)
