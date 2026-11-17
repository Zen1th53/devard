"""Lease expiry scheduler; PostgreSQL queue itself is consumed by runner leases."""

import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "apps/api"))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
import django

django.setup()
from core.execution import reap_expired  # noqa: E402

while True:
    reap_expired()
    time.sleep(5)
