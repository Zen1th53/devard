"""Run API, queue reaper and Vite locally; process supervisor handles shutdown."""

import json
import os
import shutil
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
os.chdir(ROOT)
env = {**os.environ, **json.loads((ROOT / ".local/dev-env.json").read_text())}
node = ROOT / ".local/node-v22.23.3-darwin-arm64/bin"
pnpm = ROOT / ".local/frontend-tools/node_modules/.bin"
env["PATH"] = os.pathsep.join([str(node), str(pnpm), env["PATH"]])
if not shutil.which("pnpm", path=env["PATH"]):
    raise SystemExit("pnpm unavailable; install dependencies first")
children = []


def stop(*_):
    for child in children:
        if child.poll() is None:
            os.killpg(child.pid, signal.SIGTERM)
    for child in children:
        try:
            child.wait(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)


def stop_signal(*_):
    stop()
    raise SystemExit(0)


commands = [
    [
        sys.executable,
        "-m",
        "uvicorn",
        "config.asgi:application",
        "--app-dir",
        "apps/api",
        "--host",
        "127.0.0.1",
        "--port",
        "8000",
        "--no-access-log",
    ],
    [sys.executable, "-m", "services.orchestrator"],
    ["pnpm", "dev"],
    [sys.executable, "-m", "services.fetcher"],
]


if env.get("APPSEC_CODEQL_CI_PROJECTS") or (env.get("APPSEC_CODEQL_PERSONAL_OWNER") and env.get("APPSEC_CODEQL_PERSONAL_PROJECTS")):
    commands.append([sys.executable,"apps/api/manage.py","personal_codeql_worker"])


def write_state():
    state = {
        "supervisor_pid": os.getpid(),
        "generation": str(uuid.uuid4()),
        "api_pid": children[0].pid,
        "orchestrator_pid": children[1].pid,
        "fetcher_pid": children[3].pid,
    }
    path = ROOT / ".local/serve-state.json"
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(state))
    temporary.replace(path)


def restart_control_plane(*_):
    global env
    # Rebuild rather than retaining removed credentials/configuration from the previous generation.
    env = {**os.environ, **json.loads((ROOT / ".local/dev-env.json").read_text())}
    env["PATH"] = os.pathsep.join([str(node), str(pnpm), os.environ["PATH"]])
    for child in [children[i] for i in (0, 1, 3)]:
        if child.poll() is None:
            os.killpg(child.pid, signal.SIGTERM)
    for child in [children[i] for i in (0, 1, 3)]:
        try:
            child.wait(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(child.pid, signal.SIGKILL)
            child.wait(timeout=5)
    for i in (0, 1, 3):
        children[i] = subprocess.Popen(commands[i], env=env, start_new_session=True)
    write_state()


signal.signal(signal.SIGTERM, stop_signal)
signal.signal(signal.SIGINT, stop_signal)
signal.signal(signal.SIGUSR1, restart_control_plane)
try:
    for args in commands:
        children.append(subprocess.Popen(args, env=env, start_new_session=True))
    write_state()
    print("UI: http://127.0.0.1:5173; API: http://127.0.0.1:8000", flush=True)
    while all(child.poll() is None for child in children):
        time.sleep(1)
finally:
    stop()
if any(child.returncode not in (0, -signal.SIGTERM) for child in children):
    raise SystemExit(1)
