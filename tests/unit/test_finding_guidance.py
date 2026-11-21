from types import SimpleNamespace

from core.finding_guidance import guidance


def test_fix_examples_follow_the_finding_language():
    javascript = SimpleNamespace(
        rule_id="appsec.javascript.eval", path="src/search.ts", title="Eval"
    )
    python = SimpleNamespace(rule_id="appsec.python.eval", path="demo.py", title="Eval")
    assert guidance(javascript, ["CWE-95"], ["semgrep"])["after"].startswith(
        "const value = JSON.parse"
    )
    assert guidance(python, ["CWE-95"], ["semgrep"])["after"].startswith("import json")
    unsupported = SimpleNamespace(rule_id="insecure-debug", path="Service.java", title="Debug")
    assert guidance(unsupported, ["CWE-489"], ["codeql"])["after"] is None


def test_unknown_rule_preserves_uncertainty_without_a_fabricated_patch():
    finding = SimpleNamespace(
        rule_id="custom-rule", path="src/Service.java", title="Custom finding"
    )
    data = guidance(finding, [], ["semgrep"])
    assert data["after"] is None and data["before"] is None
    assert data["validation"] and data["conditions"]
