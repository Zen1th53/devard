"""CodeQL extractors and trusted tools used by the isolated Linux worker."""

from pathlib import PurePosixPath

EXTENSIONS = {
    "cpp": ".c .cc .cpp .cxx .h .hh .hpp .hxx",
    "csharp": ".cs",
    "go": ".go",
    "java": ".java .kt .kts",
    "javascript": ".js .jsx .ts .tsx .mjs .cjs .mts .cts .es .es6 .vue .html .htm .xhtm .xhtml",
    "python": ".py",
    "ruby": ".rb .erb",
    "rust": ".rs",
    "swift": ".swift",
}
BY_SUFFIX = {s: lang for lang, suffixes in EXTENSIONS.items() for s in suffixes.split()}
TOOLS = {
    "kotlin": (
        "kotlin-compiler-2.3.21.zip",
        "sha256",
        "a8cfc1d62cd4d0de4d04f42575e40135bd620588c17d568a20eb9c7c259af14f",
    ),
    "rust": (
        "rust-1.100.0-aarch64-unknown-linux-gnu.tar.xz",
        "sha256",
        "a21f6a21818df07c1e2e7addb570af5444b3fa9dd61e3a207f4fb1c5a5e665c9",
    ),
    "javascript": (
        "node-v22.23.3-linux-arm64.tar.xz",
        "sha256",
        "a44aeb94849a299b22df10b9e622ec2f605c2183501bc40590705131de7c740f",
    ),
    "go": (
        "go1.27.4.linux-arm64.tar.gz",
        "sha256",
        "3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92",
    ),
    "csharp": (
        "dotnet-sdk-8.0.428-linux-arm64.tar.gz",
        "sha512",
        "bcc10091e404baaec01d538be8bd7125a33a8338594a6a795b1036128ace747a450d3f1482f16210b6a7ee937b911488676109156ec2c905ce31030badb1b0f2",
    ),
}


def language_for(path):
    file = PurePosixPath(path)
    if file.name in ("action.yml", "action.yaml") or (
        file.parent.as_posix() == ".github/workflows" and file.suffix in (".yaml", ".yml")
    ):
        return "actions"
    return BY_SUFFIX.get(file.suffix.lower())


def rust_roots(manifest):
    return {
        PurePosixPath(row["path"]).parent
        for row in manifest
        if PurePosixPath(row["path"]).name == "Cargo.toml"
    }


def languages_for(manifest):
    languages = {lang for row in manifest if (lang := language_for(row["path"]))}
    if "rust" in languages and not rust_roots(manifest):
        languages.remove("rust")
    return sorted(languages)


def include_source(path, langs):
    file = PurePosixPath(path)
    return (
        bool(set(langs) & {"rust", "java", "swift"})
        or language_for(path) in langs
        or ("javascript" in langs and file.suffix.lower() in {".json", ".raml", ".yaml", ".yml"})
        or ("go" in langs and file.name in {"go.mod", "go.sum", "go.work", "go.work.sum"})
        or ("go" in langs and path.endswith("vendor/modules.txt"))
    )


def uncovered_languages(manifest):
    build_languages = {}
    roots = rust_roots(manifest)
    missing = (
        {"Rust"}
        if any(
            PurePosixPath(row["path"]).suffix.lower() == ".rs"
            and not any(root in PurePosixPath(row["path"]).parents for root in roots)
            for row in manifest
        )
        else set()
    )
    return sorted(
        missing
        | {
            language
            for row in manifest
            if (language := build_languages.get(PurePosixPath(row["path"]).suffix.lower()))
        }
    )
