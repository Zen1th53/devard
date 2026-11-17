"""Supported source suffixes shared by profile, parser and snapshot reader."""

SUFFIXES = (".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
LANGUAGES = ["python", "javascript", "typescript"]


def supported(path):
    return path.endswith(SUFFIXES)
