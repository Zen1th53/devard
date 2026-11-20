"""Select scanner inputs, including IaC in snapshots imported before content classification."""

import unicodedata
import zipfile

from scanners.adapters.source_checks import selected_paths
from scanners.adapters.source_full import eligible, named_iac, structured_iac

from .storage import MAX_SOURCE, seekable


def source_paths(scanner, snapshot, *, expanded=True):
    manifest = snapshot.manifest
    if scanner == "checkov" and expanded:
        missing = {
            entry["path"]
            for entry in manifest
            if "iac" not in entry
            and eligible(scanner, entry["path"])
            and not named_iac(entry["path"])
        }
        if missing:
            detected = set()
            with (
                seekable(snapshot.object_key, MAX_SOURCE) as source,
                zipfile.ZipFile(source) as archive,
            ):
                for member in archive.infolist():
                    path = unicodedata.normalize("NFC", member.filename)
                    if path in missing:
                        with archive.open(member) as stream:
                            if structured_iac(path, stream.read(65536)):
                                detected.add(path)
            manifest = [
                {**entry, "iac": entry.get("iac", False) or entry["path"] in detected}
                for entry in manifest
            ]
    return selected_paths(scanner, manifest, expanded=expanded)
