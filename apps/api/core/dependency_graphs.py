"""Dependency paths proven by resolved lockfiles; no package installation or guessed edges."""

import json
import re
import tomllib
from collections import deque

LOCKFILES = {
    "Cargo.lock",
    "Cargo.toml",
    "uv.lock",
    "poetry.lock",
    "pyproject.toml",
    "composer.lock",
    "composer.json",
    "project.assets.json",
    "dependency-tree.json",
    "go-mod.graph",
    "go-modules.json",
}


def normalized(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def follow(nodes, roots, name, version, manifest, evidence):
    wanted = {
        key
        for key, row in nodes.items()
        if normalized(row["name"]) == normalized(name)
        and row["version"].removeprefix("v") == version.removeprefix("v")
    }
    queue = deque((key, [key], dev) for key, dev in roots)
    seen = set()
    while queue and len(seen) < 50000:
        key, chain, dev = queue.popleft()
        if key in seen or key not in nodes:
            continue
        seen.add(key)
        if key in wanted:
            return {
                "kind": "direct" if len(chain) == 1 else "transitive",
                "chain": [manifest]
                + [nodes[node]["name"] + "@" + nodes[node]["version"] for node in chain],
                "manifest": manifest,
                "dev_dependency": dev,
                "evidence": evidence,
            }
        if len(chain) < 60:
            queue.extend(
                (child, chain + [child], dev) for child in nodes[key]["deps"] if child in nodes
            )
    return None


def resolved_chain(sources, path, name, version):
    prefix = path.rsplit("/", 1)[0] + "/" if "/" in path else ""

    def read(filename):
        raw = sources.get(prefix + filename, b"")
        return (
            json.loads(raw)
            if filename.endswith(".json") or filename == "composer.lock"
            else tomllib.loads(raw.decode())
        )

    base = path.rsplit("/", 1)[-1]
    if base == "dependency-tree.json":
        document = json.loads(sources[path])
        nodes, roots = {}, []
        pending = [(child, None, 0, child.get("scope") == "test") for child in document.get("children", [])]
        while pending:
            row, parent, depth, dev = pending.pop()
            if len(nodes) >= 50000 or depth > 60:
                return None
            key = str(len(nodes))
            package = row["groupId"] + ":" + row["artifactId"]
            nodes[key] = {"name": package, "version": row["version"], "deps": []}
            if parent is None:
                roots.append((key, dev))
            else:
                nodes[parent]["deps"].append(key)
            pending.extend((child, key, depth + 1, dev) for child in row.get("children", []))
        return follow(nodes, roots, name, version, path, "Maven dependency:tree resolved graph")
    if base == "go-mod.graph":
        modules = json.loads(sources[prefix + "go-modules.json"])
        # go mod graph contains unselected versions too. Use go list -m -json all's selected graph.
        selected = {row["Path"]: row for row in modules}
        nodes, roots = {}, []
        main = {row["Path"] for row in modules if row.get("Main")}
        for module, row in selected.items():
            actual = row.get("Replace", row)
            if actual.get("Version"):
                nodes[module] = {"name": actual.get("Path", module), "version": actual["Version"], "deps": []}
        for edge in sources[path].decode().splitlines():
            parent, child = edge.split()
            parent_name = parent.rsplit("@", 1)[0]
            child_name = child.rsplit("@", 1)[0]
            if child_name not in nodes:
                continue
            if parent_name in main:
                roots.append((child_name, None))
            elif parent_name in nodes and parent.endswith("@" + selected[parent_name].get("Version", "")):
                nodes[parent_name]["deps"].append(child_name)
        return follow(nodes, roots, name, version, path, "Go selected module graph (go list -m all + go mod graph)")
    if base not in {"Cargo.lock", "uv.lock", "poetry.lock", "composer.lock", "project.assets.json"}:
        return None
    doc = read(base)
    nodes, roots = {}, []
    if base == "project.assets.json":
        # Targets may differ by framework/RID; resolve each graph independently.
        for framework, target in list(doc.get("targets", {}).items())[:50]:
            nodes = {}
            for key, value in target.items():
                if "/" not in key or value.get("type") != "package":
                    continue
                package, package_version = key.rsplit("/", 1)
                nodes[key] = {"name": package, "version": package_version, "deps": []}
            by_name = {row["name"].lower(): key for key, row in nodes.items()}
            for key in nodes:
                nodes[key]["deps"] = [
                    by_name[dep.lower()]
                    for dep in target[key].get("dependencies", {})
                    if dep.lower() in by_name
                ]
            framework_config = (
                doc.get("project", {}).get("frameworks", {}).get(framework.split("/")[0], {})
            )
            roots = [
                (by_name[dep.lower()], False)
                for dep in framework_config.get("dependencies", {})
                if dep.lower() in by_name
            ]
            result = follow(
                nodes, roots, name, version, path, "NuGet resolved assets · " + framework
            )
            if result:
                return result
        return None
    packages = (
        doc.get("package", [])
        if base != "composer.lock"
        else doc.get("packages", []) + doc.get("packages-dev", [])
    )
    if not isinstance(packages, list) or len(packages) > 50000:
        return None
    by_name = {}
    for index, row in enumerate(packages):
        if (
            not isinstance(row, dict)
            or not isinstance(row.get("name"), str)
            or not isinstance(row.get("version"), str)
        ):
            continue
        key = str(index)
        nodes[key] = {"name": row["name"], "version": row["version"], "deps": []}
        by_name.setdefault(normalized(row["name"]), []).append(key)

    def resolve(dep, exact=None):
        keys = by_name.get(normalized(dep), [])
        if exact:
            keys = [key for key in keys if nodes[key]["version"] == exact]
        return keys[0] if len(keys) == 1 else None

    for key, node in nodes.items():
        row = packages[int(key)]
        dependencies = (
            row.get("require", {}) if base == "composer.lock" else row.get("dependencies", [])
        )
        entries = dependencies if isinstance(dependencies, list) else list(dependencies)
        for entry in entries:
            exact = None
            if isinstance(entry, dict):
                dep, exact = entry.get("name", ""), entry.get("version")
            elif isinstance(entry, str):
                parts = entry.split()
                dep = parts[0]
                if base == "Cargo.lock" and len(parts) >= 2:
                    exact = parts[1]
            else:
                continue
            child = resolve(dep, exact)
            if child:
                node["deps"].append(child)
    if base == "Cargo.lock":
        manifest = read("Cargo.toml")
        package = manifest.get("package", {})
        root = resolve(package.get("name", ""), package.get("version"))
        if root:
            roots = [(key, None) for key in nodes[root]["deps"]]
    elif base == "uv.lock":
        root_rows = [
            key
            for key, node in nodes.items()
            if packages[int(key)].get("source", {}).get("editable") == "."
            or packages[int(key)].get("source", {}).get("virtual") == "."
        ]
        roots = [(child, None) for key in root_rows for child in nodes[key]["deps"]]
    elif base == "poetry.lock":
        manifest = read("pyproject.toml")
        poetry = manifest.get("tool", {}).get("poetry", {})
        for dep in poetry.get("dependencies", {}):
            key = resolve(dep)
            if key:
                roots.append((key, False))
        for group in poetry.get("group", {}).values():
            for dep in group.get("dependencies", {}):
                key = resolve(dep)
                if key:
                    roots.append((key, True))
    else:
        manifest = read("composer.json")
        for section, dev in [("require", False), ("require-dev", True)]:
            for dep in manifest.get(section, {}):
                key = resolve(dep)
                if key:
                    roots.append((key, dev))
    return follow(nodes, roots, name, version, path, base + " resolved dependency graph")
