"""Bounded ZIP validation. Reads every member; never extracts to host paths."""

import hashlib
import re
import stat
import unicodedata
import zipfile
from dataclasses import dataclass
from pathlib import PurePosixPath

from scanners.adapters.source_full import eligible, structured_iac


class InvalidArchive(ValueError):
    def __init__(self, message, *, code=None, path=None, limit=None, observed=None):
        super().__init__(message)
        self.details = (
            None
            if code is None
            else {
                "detail": message,
                "code": code,
                "path": path,
                "limit": str(limit),
                "observed": str(observed),
            }
        )


@dataclass(frozen=True)
class Limits:
    compressed: int = 250 * 1024 * 1024
    unpacked: int = 1024 * 1024 * 1024
    files: int = 100000
    depth: int = 32
    ratio: int = 100


def safe_path(name):
    normalized = unicodedata.normalize("NFC", name)
    parts = normalized.rstrip("/").split("/")
    if (
        not normalized
        or normalized.startswith("/")
        or "\\" in normalized
        or re.match(r"^[A-Za-z]:", normalized)
        or any(part in ("", ".", "..") for part in parts)
        or any(ord(c) < 32 or ord(c) == 127 for c in normalized)
    ):
        raise InvalidArchive("Unsafe ZIP path")
    return str(PurePosixPath(normalized))


def inspect_zip(path, limits=Limits()):
    if path.stat().st_size > limits.compressed:
        raise InvalidArchive("Compressed size limit exceeded")
    total = 0
    manifest = []
    seen = set()
    files = set()
    try:
        with zipfile.ZipFile(path) as archive:
            entries = archive.infolist()
            if len(entries) > limits.files:
                raise InvalidArchive("Entry count limit exceeded")
            for entry in entries:
                if entry.orig_filename != entry.filename:
                    raise InvalidArchive("Truncated ZIP filename")
                name = safe_path(entry.filename)
                if name in seen or len(name.split("/")) > limits.depth:
                    raise InvalidArchive("Duplicate path or depth limit exceeded")
                seen.add(name)
                mode = (entry.external_attr >> 16) & 0xFFFF
                kind = stat.S_IFMT(mode)
                if kind not in (0, stat.S_IFREG, stat.S_IFDIR) or entry.flag_bits & 1:
                    raise InvalidArchive("Links, special or encrypted entries forbidden")
                if entry.is_dir():
                    if kind == stat.S_IFREG:
                        raise InvalidArchive("Conflicting directory type")
                    continue
                if kind == stat.S_IFDIR:
                    raise InvalidArchive("Conflicting file type")
                files.add(name)
                digest = hashlib.sha256()
                actual = 0
                capture_prefix = eligible("checkov", name)
                prefix = bytearray()
                with archive.open(entry) as source:
                    while chunk := source.read(64 * 1024):
                        actual += len(chunk)
                        total += len(chunk)
                        if total > limits.unpacked:
                            raise InvalidArchive(
                                f"Объём распакованных данных превысил {limits.unpacked} байт "
                                f"при чтении файла «{name}» (прочитано {total} байт). "
                                "Исключите зависимости, сборки и логи из архива.",
                                code="archive_unpacked_limit",
                                path=name,
                                limit=limits.unpacked,
                                observed=total,
                            )
                        if actual > max(1, entry.compress_size) * limits.ratio:
                            ratio = round(actual / max(1, entry.compress_size), 2)
                            raise InvalidArchive(
                                f"Файл «{name}» превысил допустимое сжатие {limits.ratio}:1 "
                                f"(при проверке — {ratio}:1; прочитано {actual} байт, "
                                f"сжатый размер {entry.compress_size} байт). "
                                "Проверьте содержимое файла; лимит защищает от ZIP-бомб.",
                                code="archive_ratio_limit",
                                path=name,
                                limit=limits.ratio,
                                observed=ratio,
                            )
                        if capture_prefix and len(prefix) < 65536:
                            prefix.extend(chunk[: 65536 - len(prefix)])
                        digest.update(chunk)
                manifest.append(
                    {
                        "path": name,
                        "bytes": actual,
                        "sha256": digest.hexdigest(),
                        **({"iac": structured_iac(name, prefix)} if capture_prefix else {}),
                    }
                )
            for name in seen:
                if any(str(parent) in files for parent in PurePosixPath(name).parents):
                    raise InvalidArchive("File used as directory")
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError) as exc:
        raise InvalidArchive("Malformed or unsupported ZIP") from exc
    if not manifest:
        raise InvalidArchive("Empty source archive")
    return manifest
