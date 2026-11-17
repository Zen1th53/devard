import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from services.runner.runtime import build_argv


class RuntimePolicyTests(unittest.TestCase):
    def test_runtime_limits_do_not_depend_on_python_timeout(self):
        job = {
            "attempt_id": "test-attempt",
            "hard_deadline": (datetime.now(timezone.utc) + timedelta(seconds=300)).isoformat(),
            "profile": {"image": "test@sha256:" + "a" * 64},
        }
        argv = build_argv(job, Path("/test/workspace"), "owner")
        for flag in (
            "--timeout",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=128",
            "--memory=1024m",
            "--log-driver=none",
            "--pull=never",
        ):
            self.assertIn(flag, argv)
        self.assertNotIn("--privileged", argv)
        self.assertNotIn("--network=host", argv)
        self.assertNotIn("shell", argv)


class RuntimePreflightTests(unittest.TestCase):
    def test_missing_enforcement_is_rejected(self):
        import json
        from unittest.mock import patch

        from services.runner.runtime import preflight

        profile = {"image": "test@sha256:" + "a" * 64, "platform": "linux/arm64"}
        for changes in (
            {"security": {"rootless": True, "seccompEnabled": False}},
            {"cgroupControllers": ["cpu", "pids"]},
            {"cgroupVersion": "v1"},
        ):
            host = {
                "security": {"rootless": True, "seccompEnabled": True},
                "cgroupVersion": "v2",
                "cgroupControllers": ["cpu", "memory", "pids"],
            }
            host.update(changes)
            with (
                self.subTest(changes=changes),
                patch("services.runner.runtime.platform.system", return_value="Linux"),
                patch("services.runner.runtime.os.geteuid", return_value=1000),
                patch(
                    "services.runner.runtime.command",
                    return_value=json.dumps({"host": host}).encode(),
                ),
                self.assertRaises(RuntimeError),
            ):
                preflight(profile)
