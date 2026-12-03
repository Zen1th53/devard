import pytest

from services.codeql.distribution import BUNDLES, tools_for


def test_native_toolchains_are_complete_and_distinct():
    arm, amd = tools_for("arm64"), tools_for("amd64")
    assert set(arm) == set(amd) == {"go", "rust", "javascript", "csharp", "kotlin"}
    assert BUNDLES["arm64"][1] != BUNDLES["amd64"][1]
    for language in set(arm) - {"kotlin"}:
        assert arm[language][0] != amd[language][0]
        assert arm[language][2] != amd[language][2]
    with pytest.raises(ValueError, match="Unsupported"):
        tools_for("unknown")
