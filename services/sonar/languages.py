"""Inputs handled by the standalone SonarScanner with the bundled server analyzers."""

from pathlib import PurePosixPath

PROFILE = "multilanguage-static-v2"
SUFFIXES = {
    ".cs", ".vb", ".csproj", ".vbproj", ".sln", ".slnx", ".props", ".targets", ".resx",
    ".py",
    ".ipynb",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".mts",
    ".cts",
    ".vue",
    ".css",
    ".scss",
    ".less",
    ".html",
    ".htm",
    ".xhtml",
    ".jsp",
    ".jspx",
    ".go",
    ".php",
    ".php3",
    ".php4",
    ".php5",
    ".phtml",
    ".kt",
    ".kts",
    ".java",
    ".as",
    ".mxml",
    ".xml",
    ".xsd",
    ".xsl",
    ".xslt",
    ".json",
    ".yaml",
    ".yml",
    ".tf",
    ".dockerfile",
}


def dotnet_project(manifest):
    return any(row["path"].endswith((".csproj", ".vbproj", ".sln", ".slnx")) for row in manifest)


def supported(path):
    name = PurePosixPath(path)
    return not any(
        part.startswith(".") and part not in {".github", ".gitlab"} for part in name.parts[:-1]
    ) and (name.suffix.lower() in SUFFIXES or name.name.lower().split(".")[0] == "dockerfile")


def java_binary_root(path):
    """Accept existing Maven/Gradle class directories as read-only analyzer inputs."""
    name = PurePosixPath(path)
    if name.suffix != ".class" or any(part.startswith(".") for part in name.parts):
        return None
    for root in name.parents:
        value = root.as_posix()
        if any(
            value == tail or value.endswith("/" + tail)
            for tail in (
                "target/classes",
                "target/test-classes",
                "build/classes/java/main",
                "build/classes/java/test",
            )
        ):
            return value
    return None
