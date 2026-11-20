#!/bin/sh
# Single-user CLI validation on the pinned MIT-licensed pypa/sampleproject fixture.
# Supply the official Linux arm64 bundle and source archive in a private directory.
set -eu
: "${1:?Usage: sampleproject.sh PRIVATE_DIRECTORY (containing bundle.tar.gz and sample.tar.gz)}"
cd "$1"
umask 077
test ! -e result.sarif || { echo 'result.sarif already exists' >&2; exit 1; }
echo '6f6d9d761cb558f0506acee422ea8f7e38e83d8c1010ad6e676e3bcd56471cca  bundle.tar.gz
fd8597e4d351a9fd42007f48339dc93ee6469d8555fd0ff24906c69905357c01  sample.tar.gz' | shasum -a 256 --check
image='python@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df'
id=$(docker create --platform linux/arm64 --network none --cpus 2 --memory 4g \
  --pids-limit 512 --cap-drop ALL --security-opt no-new-privileges \
  --user 65534:65534 -w /tmp -e HOME=/tmp "$image" sh -ec '
  mkdir bundle source
  tar -xzf bundle.tar.gz -C bundle
  tar -xzf sample.tar.gz -C source --strip-components=1
  bundle/codeql/codeql version
  bundle/codeql/codeql database create /tmp/db --language=python --build-mode=none --source-root=/tmp/source --threads=1
  bundle/codeql/codeql database analyze /tmp/db codeql/python-queries:codeql-suites/python-code-scanning.qls \
    --format=sarif-latest --output=/tmp/result.sarif --threads=1 --ram=2048')
trap 'docker rm -fv "$id" >/dev/null' EXIT
python3 - "$id" <<'PYTHON'
import subprocess
import sys
import tarfile

# Set permissions inside the container without changing private operator files.
with subprocess.Popen(["docker", "cp", "-", sys.argv[1] + ":/tmp"], stdin=subprocess.PIPE) as copy:
    with tarfile.open(fileobj=copy.stdin, mode="w|") as archive:
        for filename in ("bundle.tar.gz", "sample.tar.gz"):
            info = archive.gettarinfo(filename, arcname=filename)
            info.mode = 0o444
            with open(filename, "rb") as source:
                archive.addfile(info, source)
    copy.stdin.close()
    if copy.wait():
        raise SystemExit("Failed to stage CodeQL fixture")
PYTHON
docker start -a "$id"
test "$(docker inspect --format '{{.State.ExitCode}}' "$id")" = 0
docker cp "$id:/tmp/result.sarif" ./result.sarif
