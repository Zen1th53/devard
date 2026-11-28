#!/usr/bin/env python3
"""Run native Maven/Go resolution in the build's CI job and emit bounded evidence for ASOC."""

import argparse
import json
import subprocess
import tempfile
from pathlib import Path


def command(argv, cwd):
    with tempfile.TemporaryFile() as output:
        result = subprocess.run(
            argv, cwd=cwd, stdout=output, stderr=subprocess.DEVNULL, timeout=300
        )
        if result.returncode or output.tell() > 512 * 1024:
            raise ValueError("Dependency resolver failed or output exceeds 512 KiB")
        output.seek(0)
        return output.read().decode()


def concatenated_json(raw):
    decoder = json.JSONDecoder()
    result = []
    while raw.strip():
        raw = raw.lstrip()
        value, end = decoder.raw_decode(raw)
        result.append(value)
        raw = raw[end:]
    return result


def resolve(root):
    documents, diagnostics = {}, []
    candidates = sorted(root.rglob("pom.xml")) + sorted(root.rglob("go.mod"))
    for manifest in candidates[:100]:
        if any(
            part in {".git", "vendor", "node_modules"} for part in manifest.relative_to(root).parts
        ):
            continue
        directory = manifest.parent
        prefix = directory.relative_to(root).as_posix()
        prefix = "" if prefix == "." else prefix + "/"
        try:
            if manifest.name == "pom.xml":
                with tempfile.TemporaryDirectory() as temporary:
                    output = Path(temporary) / "tree.json"
                    command(
                        [
                            "mvn",
                            "-B",
                            "-N",
                            "org.apache.maven.plugins:maven-dependency-plugin:3.9.0:tree",
                            "-DoutputType=json",
                            "-DoutputFile=" + str(output),
                        ],
                        directory,
                    )
                    if output.stat().st_size > 512 * 1024:
                        raise ValueError()
                    documents[prefix + "dependency-tree.json"] = output.read_text()
            else:
                documents[prefix + "go-mod.graph"] = command(["go", "mod", "graph"], directory)
                documents[prefix + "go-modules.json"] = json.dumps(
                    concatenated_json(command(["go", "list", "-m", "-json", "all"], directory))
                )
        except (OSError, ValueError, subprocess.SubprocessError):
            diagnostics.append({"manifest": prefix + manifest.name, "reason": "resolution_failed"})
    payload = {
        "documents": documents,
        "diagnostics": diagnostics,
        "producer": "maven-3.9.0-go-native-v1",
    }
    if len(json.dumps(payload).encode()) > 900 * 1024:
        raise ValueError("Combined dependency evidence exceeds 900 KiB")
    return payload


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, default=Path("appsec-dependencies.json"))
    args = parser.parse_args()
    args.output.write_text(json.dumps(resolve(args.root.resolve()), indent=2))
