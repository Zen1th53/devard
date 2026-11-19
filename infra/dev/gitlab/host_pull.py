"""Verified host-side OCI download for slow VM registry links; anonymous Docker Hub only."""

import concurrent.futures
import hashlib
import json
import shutil
import subprocess
import tarfile
import threading
import time

import requests
from install import DOCKER, PRIVATE


def pull(repository, tag):
    repo = repository if "/" in repository else "library/" + repository
    token = requests.get(
        "https://auth.docker.io/token",
        params={"service": "registry.docker.io", "scope": "repository:" + repo + ":pull"},
        timeout=20,
    ).json()["token"]
    headers = {
        "Authorization": "Bearer " + token,
        "Accept": "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json",
    }
    base = "https://registry-1.docker.io/v2/" + repo + "/"

    cache = {"token": token, "until": time.time() + 120}
    refresh_lock = threading.Lock()

    def fresh_headers():
        with refresh_lock:
            if time.time() >= cache["until"]:
                current = requests.get(
                    "https://auth.docker.io/token",
                    params={
                        "service": "registry.docker.io",
                        "scope": "repository:" + repo + ":pull",
                    },
                    timeout=20,
                ).json()["token"]
                cache.update(token=current, until=time.time() + 120)
            return {**headers, "Authorization": "Bearer " + cache["token"]}

    def manifest(ref):
        r = requests.get(base + "manifests/" + ref, headers=headers, timeout=30)
        r.raise_for_status()
        return r.content, r.json(), r.headers["Content-Type"].split(";")[0]

    raw, index, index_media = manifest(tag)
    if "manifests" in index:
        descriptor = next(
            m
            for m in index["manifests"]
            if m.get("platform", {}).get("architecture") == "arm64"
            and m.get("platform", {}).get("os") == "linux"
        )
        raw, document, media = manifest(descriptor["digest"])
        if "sha256:" + hashlib.sha256(raw).hexdigest() != descriptor["digest"]:
            raise RuntimeError("Official manifest digest mismatch")
    else:
        document = index
        media = index_media
    digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    layout = PRIVATE / "oci-cache"
    blobs = layout / "blobs/sha256"
    blobs.mkdir(parents=True, exist_ok=True)
    (blobs / digest.split(":")[1]).write_bytes(raw)
    all_blobs = [document["config"], *document["layers"]]

    def file_sha256(path):
        with path.open("rb") as source:
            return hashlib.file_digest(source, "sha256").hexdigest()

    def download(item):
        key = item["digest"].split(":")[1]
        path = blobs / key
        if path.exists() and path.stat().st_size == item["size"] and file_sha256(path) == key:
            return
        size = item["size"]
        url = base + "blobs/" + item["digest"]
        part = 16 * 1024 * 1024
        temporary = path.with_suffix(".download")
        chunks = path.with_suffix(".chunks")
        chunks.mkdir(exist_ok=True)
        ranges = [(start, min(start + part, size) - 1) for start in range(0, size, part)]

        def chunk(bounds):
            start, end = bounds
            saved = chunks / str(start)
            if saved.exists() and saved.stat().st_size == end - start + 1:
                return
            pending = saved.with_suffix(".tmp")
            for attempt in range(8):
                try:
                    with requests.get(
                        url,
                        headers={**fresh_headers(), "Range": f"bytes={start}-{end}"},
                        stream=True,
                        timeout=(15, 45),
                    ) as r:
                        r.raise_for_status()
                        if r.status_code != 206 and len(ranges) > 1:
                            raise RuntimeError("Registry ignored byte range")
                        total = 0
                        with pending.open("wb") as out:
                            for block in r.iter_content(256 * 1024):
                                total += len(block)
                                if total > end - start + 1:
                                    raise RuntimeError("Registry range exceeded")
                                out.write(block)
                        if total != end - start + 1:
                            raise RuntimeError("Incomplete registry range")
                    pending.replace(saved)
                    return
                except (requests.RequestException, RuntimeError):
                    cache["until"] = 0
                    if attempt == 7:
                        raise
                    time.sleep(2)

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            for done, _ in enumerate(pool.map(chunk, ranges), 1):
                if size > 100 * 1024**2 and done % 8 == 0:
                    print(
                        repository
                        + ": "
                        + str(round(done / len(ranges) * 100))
                        + "% verified download chunks",
                        flush=True,
                    )
        with temporary.open("wb") as out:
            for start, _ in ranges:
                with (chunks / str(start)).open("rb") as source:
                    shutil.copyfileobj(source, out)
        if file_sha256(temporary) != key:
            raise RuntimeError("Downloaded OCI blob digest mismatch")
        temporary.replace(path)

    for item in all_blobs:
        download(item)
    (layout / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
    name = repository + ":" + tag
    (layout / "index.json").write_text(
        json.dumps(
            {
                "schemaVersion": 2,
                "manifests": [
                    {
                        "mediaType": media,
                        "digest": digest,
                        "size": len(raw),
                        "platform": {"architecture": "arm64", "os": "linux"},
                        "annotations": {
                            "org.opencontainers.image.ref.name": name,
                            "io.containerd.image.name": "docker.io/" + repo + "@" + digest,
                        },
                    }
                ],
            }
        )
    )
    archive = PRIVATE / (repository.replace("/", "-") + ".oci.tar")
    with tarfile.open(archive, "w") as tar:
        for file in [
            layout / "oci-layout",
            layout / "index.json",
            blobs / digest.split(":")[1],
            *[blobs / x["digest"].split(":")[1] for x in all_blobs],
        ]:
            tar.add(file, arcname=str(file.relative_to(layout)))
    subprocess.run([*DOCKER, "load", "-i", str(archive)], check=True)
    archive.unlink()
    print(repository + " loaded from SHA256-verified official OCI blobs", flush=True)
    return repository + "@" + digest


if __name__ == "__main__":
    import sys

    pull(sys.argv[1], sys.argv[2])
