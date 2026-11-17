"""Request a real API+orchestrator restart from the local supervisor and verify PIDs."""

import json
import os
import signal
import time
from pathlib import Path

state_path = Path(__file__).resolve().parents[2] / ".local/serve-state.json"
before = json.loads(state_path.read_text())
os.kill(before["supervisor_pid"], signal.SIGUSR1)
for _ in range(50):
    time.sleep(0.2)
    after = json.loads(state_path.read_text())
    if after["generation"] != before["generation"]:
        assert after["api_pid"] != before["api_pid"]
        assert after["orchestrator_pid"] != before["orchestrator_pid"]
        print("Control-plane processes restarted; generation and PIDs changed")
        break
else:
    raise SystemExit("Control-plane supervisor did not confirm restart")
