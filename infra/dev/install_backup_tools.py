"""Build pinned official PostgreSQL 17 dump/restore clients under .local only."""

import hashlib
import subprocess
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VERSION = "17.7"
SHA256 = "ef9e343302eccd33112f1b2f0247be493cb5768313adeb558b02de8797a2e9b5"


def main():
    prefix = ROOT / ".local/backup-tools/postgresql"
    if all((prefix / "bin" / name).exists() for name in ["pg_dump", "pg_restore"]):
        print("Local PostgreSQL backup clients already present")
        return
    work = ROOT / ".local/backup-tools/build"
    work.mkdir(parents=True, exist_ok=True)
    archive = work / f"postgresql-{VERSION}.tar.bz2"
    if not archive.exists():
        with (
            urllib.request.urlopen(
                f"https://ftp.postgresql.org/pub/source/v{VERSION}/{archive.name}", timeout=30
            ) as response,
            archive.open("wb") as output,
        ):
            size = 0
            while chunk := response.read(65536):
                size += len(chunk)
                if size > 40 * 1024**2:
                    raise RuntimeError("Source archive limit")
                output.write(chunk)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != SHA256:
        raise SystemExit("PostgreSQL source checksum mismatch")
    source = work / f"postgresql-{VERSION}"
    if not source.exists():
        with tarfile.open(archive) as tar:
            tar.extractall(work, filter="data")
    with (work / "build.log").open("w") as log:
        for command in [
            [
                "./configure",
                "--prefix=" + str(prefix),
                "--without-readline",
                "--without-zlib",
                "--without-icu",
                "--without-lz4",
                "--without-zstd",
                "--without-gssapi",
            ],
            ["make", "-j4"],
            ["make", "-C", "src/interfaces/libpq", "install"],
            ["make", "-C", "src/bin/pg_dump", "install"],
        ]:
            subprocess.run(command, cwd=source, stdout=log, stderr=subprocess.STDOUT, check=True)
    for name in ["pg_dump", "pg_restore"]:
        if not (prefix / "bin" / name).exists():
            raise SystemExit("Client build missing output")
    print("Pinned PostgreSQL backup clients installed under .local/backup-tools/postgresql")


if __name__ == "__main__":
    main()
