from services.codeql.languages import TOOLS, include_source, languages_for, uncovered_languages


def test_cargo_project_is_supported_and_preserves_build_inputs():
    manifest = [{"path": "Cargo.toml"}, {"path": "src/lib.rs"}]
    assert languages_for(manifest) == ["rust"]
    assert uncovered_languages(manifest) == []
    for path in [
        "Cargo.toml",
        "Cargo.lock",
        "build.rs",
        ".cargo/config.toml",
        "vendor/dependency/lib.rs",
        "assets/schema.json",
    ]:
        assert include_source(path, ["rust"])
    assert TOOLS["rust"][0].startswith("rust-1.100.0-")


def test_unowned_rust_files_do_not_claim_full_extraction():
    assert languages_for([{"path": "lib.rs"}]) == []
    assert uncovered_languages([{"path": "lib.rs"}]) == ["Rust"]
    mixed = [
        {"path": "crate/Cargo.toml"},
        {"path": "crate/src/lib.rs"},
        {"path": "other.rs"},
        {"path": "App.kt"},
    ]
    assert languages_for(mixed) == ["java", "rust"]
    assert uncovered_languages(mixed) == ["Rust"]
