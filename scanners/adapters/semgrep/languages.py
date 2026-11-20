"""File types covered by the pinned Semgrep OSS rule pack."""

from pathlib import PurePosixPath

PROFILE_ID = "multilanguage-semgrep-local-v4"

EXTENSIONS = {
    "python": (".py", ".pyi"),
    "javascript": (".js", ".jsx", ".mjs", ".cjs"),
    "typescript": (".ts", ".tsx", ".mts", ".cts"),
    "c": (".c", ".h"),
    "cpp": (".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx"),
    "csharp": (".cs",),
    "java": (".java",),
    "scala": (".scala",),
    "go": (".go",),
    "ruby": (".rb",),
    "php": (".php",),
    "kotlin": (".kt", ".kts"),
    "swift": (".swift",),
    "rust": (".rs",),
    "bash": (".sh", ".bash"),
    "hcl": (".tf", ".hcl"),
    "dockerfile": (".dockerfile",),
    "dart": (".dart",),
    "lua": (".lua",),
    "ocaml": (".ml", ".mli"),
    "solidity": (".sol",),
}
LANGUAGES = list(EXTENSIONS)
SUFFIXES = tuple(suffix for extensions in EXTENSIONS.values() for suffix in extensions)


def supported(path):
    name = PurePosixPath(path).name
    return name.endswith(SUFFIXES) or name.split(".")[0].lower() == "dockerfile"
