import json

from integrations.gitlab import resolve_dependencies as resolver


def test_maven_modules_do_not_overwrite_parent_output(tmp_path, monkeypatch):
    (tmp_path / "pom.xml").write_text("<project/>")
    child = tmp_path / "child"
    child.mkdir()
    (child / "pom.xml").write_text("<project/>")

    def command(argv, cwd):
        assert "-N" in argv  # Each manifest owns one tree, no reactor output overwrite.
        output = next(arg.split("=", 1)[1] for arg in argv if arg.startswith("-DoutputFile="))
        from pathlib import Path

        Path(output).write_text(json.dumps({"artifactId": cwd.name}))
        return ""

    monkeypatch.setattr(resolver, "command", command)
    result = resolver.resolve(tmp_path)
    assert not result["diagnostics"]
    assert json.loads(result["documents"]["dependency-tree.json"])["artifactId"] == tmp_path.name
    assert json.loads(result["documents"]["child/dependency-tree.json"])["artifactId"] == "child"
