"""Bounded build settings shared by API and isolated executors."""

import re


def validate(value):
    if not isinstance(value, dict) or set(value) - {"codeql", "sonar"}:
        raise ValueError("Expected codeql and/or sonar build configuration")
    for engine, build in value.items():
        if not isinstance(build, dict) or set(build) - {"image", "commands"}:
            raise ValueError("Build profile accepts image and commands")
        if build.get("image") and not re.fullmatch(r"[a-z0-9./:_-]+@sha256:[a-f0-9]{64}", build["image"]):
            raise ValueError("Build image must be pinned by digest")
        commands = build.get("commands", {})
        if not isinstance(commands, dict) or set(commands) - ({"java", "cpp", "csharp", "go", "swift"} if engine == "codeql" else {"build"}):
            raise ValueError("Unknown build language")
        for configuration in commands.values():
            if not isinstance(configuration, dict) or set(configuration) != {"argv", "cwd"}:
                raise ValueError("Each command needs argv and cwd")
            argv, cwd = configuration["argv"], configuration["cwd"]
            if not isinstance(argv, list) or not 1 <= len(argv) <= 64 or any(not isinstance(arg, str) or not 1 <= len(arg) <= 2048 or "\x00" in arg for arg in argv):
                raise ValueError("Invalid build arguments")
            if not isinstance(cwd, str) or len(cwd) > 500 or cwd.startswith("/") or ".." in cwd.split("/") or "\\" in cwd or any(ord(c) < 32 for c in cwd):
                raise ValueError("Build cwd must be relative to snapshot")
    return value

