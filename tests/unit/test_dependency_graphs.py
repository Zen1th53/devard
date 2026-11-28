import json

from apps.api.core.dependency_graphs import resolved_chain


def test_cargo_resolves_exact_versions_and_does_not_guess_ambiguous_edges():
    sources = {
        "Cargo.toml": b'[package]\nname="app"\nversion="1.0.0"',
        "Cargo.lock": b'[[package]]\nname="app"\nversion="1.0.0"\ndependencies=["direct 2.0.0"]\n[[package]]\nname="direct"\nversion="2.0.0"\ndependencies=["affected 3.0.0"]\n[[package]]\nname="affected"\nversion="3.0.0"\n[[package]]\nname="affected"\nversion="4.0.0"',
    }
    result = resolved_chain(sources, "Cargo.lock", "affected", "3.0.0")
    assert result["kind"] == "transitive"
    assert result["chain"] == ["Cargo.lock", "direct@2.0.0", "affected@3.0.0"]
    assert resolved_chain(sources, "Cargo.lock", "affected", "4.0.0") is None


def test_composer_proven_chain_and_dev_root():
    sources = {
        "api/composer.json": json.dumps({"require-dev": {"test/runner": "^1"}}).encode(),
        "api/composer.lock": json.dumps(
            {
                "packages-dev": [
                    {
                        "name": "test/runner",
                        "version": "1.2.0",
                        "require": {"vendor/affected": "^2"},
                    },
                    {"name": "vendor/affected", "version": "v2.1.0"},
                ]
            }
        ).encode(),
    }
    result = resolved_chain(sources, "api/composer.lock", "vendor/affected", "2.1.0")
    assert result["dev_dependency"] is True
    assert result["kind"] == "transitive"


def test_uv_graph_from_editable_project():
    sources = {
        "uv.lock": b'[[package]]\nname="app"\nversion="0.1.0"\nsource={editable="."}\ndependencies=[{name="fastapi"}]\n[[package]]\nname="fastapi"\nversion="1.0.0"\ndependencies=[{name="starlette"}]\n[[package]]\nname="starlette"\nversion="0.1.0"'
    }
    result = resolved_chain(sources, "uv.lock", "starlette", "0.1.0")
    assert result["chain"] == ["uv.lock", "fastapi@1.0.0", "starlette@0.1.0"]
    assert result["kind"] == "transitive"


def test_nuget_resolved_target():
    sources = {
        "obj/project.assets.json": json.dumps(
            {
                "targets": {
                    "net8.0": {
                        "Direct/1.0.0": {"type": "package", "dependencies": {"Affected": "2.0.0"}},
                        "Affected/2.0.0": {"type": "package"},
                    }
                },
                "project": {
                    "frameworks": {
                        "net8.0": {
                            "dependencies": {"Direct": {"target": "Package", "version": "[1.0.0,)"}}
                        }
                    }
                },
            }
        ).encode()
    }
    result = resolved_chain(sources, "obj/project.assets.json", "Affected", "2.0.0")
    assert result["kind"] == "transitive"
    assert result["chain"][-2:] == ["Direct@1.0.0", "Affected@2.0.0"]


def test_maven_tree_keeps_selected_versions_and_scope():
    tree = {'groupId': 'org.demo', 'artifactId': 'app', 'version': '1', 'children': [{'groupId':'org.demo','artifactId':'direct','version':'2','scope':'test','children':[{'groupId':'org.demo','artifactId':'affected','version':'3'}]}]}
    result = resolved_chain({'dependency-tree.json':json.dumps(tree).encode()}, 'dependency-tree.json', 'org.demo:affected', '3')
    assert result['kind'] == 'transitive' and result['dev_dependency'] is True
    assert result['chain'][-1] == 'org.demo:affected@3'


def test_go_graph_uses_selected_module_versions_and_replacements():
    sources = {'go-mod.graph': b'app example.com/direct@v1.0.0\nexample.com/direct@v1.0.0 example.com/affected@v1.0.0\nexample.com/direct@v0.1.0 example.com/stale@v1.0.0\n', 'go-modules.json':json.dumps([{'Path':'app','Main':True},{'Path':'example.com/direct','Version':'v1.0.0'},{'Path':'example.com/affected','Version':'v2.0.0'},{'Path':'example.com/stale','Version':'v1.0.0'}]).encode()}
    result=resolved_chain(sources,'go-mod.graph','example.com/affected','2.0.0')
    assert result['kind']=='transitive'
    assert resolved_chain(sources,'go-mod.graph','example.com/stale','1.0.0') is None
