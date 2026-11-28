"""Container entry points; one runtime configuration, no secrets in CLI arguments."""

import asyncio
import os
import runpy
import sys
from pathlib import Path

from infra.ops.common import load_env
from infra.ops.runtime_policy import validate_runtime


def setup():
    load_env(Path("/runtime/runtime.json"))
    validate_runtime(os.environ)
    os.environ["DJANGO_SETTINGS_MODULE"] = "config.production"
    sys.path.insert(0, "/opt/devard/apps/api")
    import django

    django.setup()


def main():
    setup()
    command = sys.argv[1] if len(sys.argv) > 1 else "api"
    from django.core.management import call_command

    if command == "api":
        import uvicorn

        call_command("check", deploy=True, fail_level="ERROR")
        uvicorn.run(
            "config.asgi:application",
            host="0.0.0.0",
            port=8000,
            workers=int(os.environ.get("DEVARD_API_WORKERS", "2")),
            proxy_headers=False,
            access_log=False,
        )
    elif command in ("orchestrator", "fetcher"):
        runpy.run_module("services." + command, run_name="__main__")
    elif command == "migrate":
        call_command("migrate", interactive=False)
    elif command == "initialize":
        from infra.production.initialize import initialize

        asyncio.run(initialize())
    elif command == "manage":
        from django.core.management import execute_from_command_line

        execute_from_command_line(["manage.py", *sys.argv[2:]])
    elif command == "metrics":
        sys.argv = [
            "metrics",
            "--env-file",
            "/runtime/runtime.json",
            "--output",
            "/metrics/devard.prom",
        ]
        runpy.run_module("infra.ops.metrics", run_name="__main__")
    elif command == "backup":
        sys.argv = [
            "backup",
            "--env-file",
            "/runtime/runtime.json",
            "--tools",
            "/usr/local/bin",
            *sys.argv[2:],
        ]
        runpy.run_module("infra.ops.backup", run_name="__main__")
    else:
        raise SystemExit("Unsupported service command")


if __name__ == "__main__":
    main()
