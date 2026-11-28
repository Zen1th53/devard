"""Loopback ASGI load and lease-recovery acceptance on a disposable PostgreSQL DB.

Run explicitly with POSTGRES_DB=appsec_pilot_load python -m pytest -qs tests/e2e/pilot_load.py.
The fixture stores synthetic metadata and never starts a scanner or contacts a target.
"""

import hashlib
import json
import math
import os
import platform
import secrets
import socket
import time
import uuid
import zipfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from threading import Thread

import pytest
import requests
import uvicorn
from config.asgi import application
from core.models import (
    Artifact,
    Finding,
    JobAttempt,
    Membership,
    Observation,
    Organization,
    OutboxEvent,
    Project,
    ScannerJob,
    ScanRun,
    SourceSnapshot,
)
from core.profile import RULES_PATH
from django.contrib.auth import get_user_model
from django.db import connection, connections, transaction
from django.test import Client

from infra.ops.common import ROOT, write_private

PROJECTS = 50
USERS = 100
PER_PROJECT = 2000
OBSERVATIONS_PER_FINDING = 10
PARALLELISM = 10


def seed_history(project, user, snapshot):
    """Use set-based inserts, with one complete historical report per run."""
    now = datetime.now(timezone.utc)
    with connection.cursor() as cursor:
        cursor.execute(
            """INSERT INTO core_finding
            (id,created_at,status,disposition,triage_revision,project_id,title,rule_id,path,
             severity,fingerprint,fingerprint_version,ambiguous,last_seen)
            SELECT md5(%s || n)::uuid, now(), 'open','active',0,%s,'Synthetic finding '||n,
             'fixture.rule','sample.py','medium',md5(%s||n),'test',false,now()
            FROM generate_series(1,%s) n""",
            (str(project.id), project.id, str(project.id), PER_PROJECT),
        )
    for number in range(OBSERVATIONS_PER_FINDING):
        with transaction.atomic():
            run = ScanRun.objects.create(
                project=project,
                snapshot=snapshot,
                created_by=user,
                status="completed",
                coverage="complete",
                finished_at=now,
                profile={},
                idempotency_key=f"historical-{number}",
                request_sha256="0" * 64,
            )
            job = ScannerJob.objects.create(run=run, status="succeeded", coverage="complete")
            attempt = JobAttempt.objects.create(
                job=job,
                runner_id="fixture",
                status="succeeded",
                hard_deadline=now,
                lease_expires_at=now,
                fencing_token=1,
                finished_at=now,
            )
            artifact = Artifact.objects.create(
                attempt=attempt, object_key="reports/" + "0" * 32 + ".json", sha256="0" * 64, size=0
            )
            with connection.cursor() as cursor:
                cursor.execute(
                    """WITH observations AS (
                        INSERT INTO core_observation
                        (id,created_at,severity,attempt_id,artifact_id,result_index,provenance,location,original_severity)
                        SELECT gen_random_uuid(),now(),'medium',%s,%s,n,'{"scanner":"semgrep"}'::jsonb,
                               '{"start_line":1,"cwes":["CWE-20"]}'::jsonb,'WARNING' FROM generate_series(1,%s) n
                        RETURNING id,result_index),
                    snippets AS (
                        INSERT INTO core_evidence(id,created_at,observation_id,snippet)
                        SELECT gen_random_uuid(), now(), id, 'synthetic fixture line' FROM observations)
                    INSERT INTO core_occurrence(id,created_at,finding_id,observation_id,snapshot_id)
                    SELECT gen_random_uuid(),now(),md5(%s||result_index)::uuid,id,%s FROM observations""",
                    (attempt.id, artifact.id, PER_PROJECT, str(project.id), snapshot.id),
                )


@contextmanager
def loopback_server():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen()
        server = uvicorn.Server(
            uvicorn.Config(
                application,
                access_log=False,
                log_level="error",
                lifespan="off",
                timeout_graceful_shutdown=3,
            )
        )
        thread = Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        origin = f"http://127.0.0.1:{sock.getsockname()[1]}"
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(0.05)
            assert server.started
            yield origin
        finally:
            server.should_exit = True
            thread.join(8)
            assert not thread.is_alive()


def session(user):
    client = Client()
    client.force_login(user)
    web = requests.Session()
    web.trust_env = False
    web.cookies.set("sessionid", client.cookies["sessionid"].value)
    csrf = secrets.token_hex(16)
    web.cookies.set("csrftoken", csrf)
    web.headers["X-CSRFToken"] = csrf
    return web


def measure(session, method, url, status=200, **kwargs):
    start = time.perf_counter()
    with session.request(method, url, timeout=15, **kwargs) as response:
        assert response.status_code == status, (url, response.status_code)
        value = response.json()
    return (time.perf_counter() - start) * 1000, value


def distribution(samples):
    ordered = sorted(samples)
    return {
        "samples": len(ordered),
        "p95_ms": round(ordered[math.ceil(0.95 * len(ordered)) - 1], 1),
        "max_ms": round(ordered[-1], 1),
    }


def status_delay(session, base, run_id):
    """Commit just after the first idle poll, then time receipt of that exact event."""
    try:
        with session.get(
            base + f"/scan-runs/{run_id}/events",
            headers={"Accept": "text/event-stream"},
            stream=True,
            timeout=12,
        ) as response:
            response.raise_for_status()
            lines = response.iter_lines(chunk_size=1)
            assert any(line.startswith(b": keepalive") for line in lines)
            start = time.perf_counter()
            event = OutboxEvent.objects.create(
                run_id=run_id, kind="run.state", payload={"status": "running"}
            )
            for line in lines:
                if line.startswith(b"data: ") and json.loads(line[6:])["event_id"] == str(event.id):
                    return (time.perf_counter() - start) * 1000
            raise AssertionError("Event stream ended")
    finally:
        connections.close_all()


@pytest.mark.django_db(transaction=True)
def test_pilot_load(settings, tmp_path):
    with connection.cursor() as cursor:
        cursor.execute("SELECT current_database()")
        assert cursor.fetchone()[0] == "test_appsec_pilot_load", "Use the dedicated pytest database"
    settings.ORCHESTRATION = "legacy"
    settings.AUTH_MODE = "local"
    settings.STORAGE_BACKEND = "local"
    settings.ARTIFACT_ROOT = tmp_path / "artifacts"
    settings.RUNNER_ALLOW_LEGACY_BOOTSTRAP = False
    profile = tmp_path / "metadata-only-profile.json"
    profile.write_text(
        json.dumps(
            {
                "image": "fixture/semgrep@sha256:" + "1" * 64,
                "platform": "linux/arm64",
                "license_reviewed": True,
                "scanner_version": "1.99.0",
                "rules_sha256": hashlib.sha256(RULES_PATH.read_bytes()).hexdigest(),
            }
        )
    )
    settings.SCANNER_PROFILE = str(profile)
    org = Organization.objects.create(name="Synthetic pilot")
    users = get_user_model().objects.bulk_create(
        [get_user_model()(username=f"pilot-{n}") for n in range(USERS)]
    )
    source = b"# Synthetic source for load testing\n" * 30
    archive = settings.ARTIFACT_ROOT / 'snapshots' / ('0' * 32 + '.zip')
    archive.parent.mkdir(parents=True)
    with zipfile.ZipFile(archive, 'w') as bundle:
        bundle.writestr('sample.py', source)
    archive_digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    projects = []
    snapshots = []
    for n in range(PROJECTS):
        p = Project.objects.create(organization=org, name=f"project-{n}")
        Membership.objects.create(project=p, user=users[n], role="maintainer")
        Membership.objects.create(project=p, user=users[n + PROJECTS], role="viewer")
        snap = SourceSnapshot.objects.create(
            project=p,
            uploaded_by=users[n],
            archive_sha256=archive_digest,
            object_key="snapshots/" + "0" * 32 + ".zip",
            manifest=[{"path": "sample.py", "sha256": hashlib.sha256(source).hexdigest()}],
            origin={"kind": "zip"},
        )
        seed_history(p, users[n], snap)
        projects.append(p)
        snapshots.append(snap)
    # One portfolio operator sees all 50 projects. Other viewers retain one project.
    Membership.objects.bulk_create(
        [Membership(project=p, user=users[-1], role="viewer") for p in projects[:-1]]
    )
    with connection.cursor() as cursor:
        cursor.execute("ANALYZE")
    assert Finding.objects.count() == PROJECTS * PER_PROJECT
    assert Observation.objects.count() == PROJECTS * PER_PROJECT * OBSERVATIONS_PER_FINDING
    sessions = [session(user) for user in users]
    measurements = defaultdict(list)
    try:
        with loopback_server() as origin, ThreadPoolExecutor(PARALLELISM) as pool:
            base = origin + "/api/v1"

            def register(n):
                web = sessions[n]
                p = f"{base}/projects/{projects[n].id}"
                _, runner = measure(
                    web,
                    "POST",
                    p + "/runners",
                    201,
                    json={"name": "pilot", "scanners": ["semgrep"]},
                )
                duration, run = measure(
                    web,
                    "POST",
                    p + "/scan-runs",
                    201,
                    json={"snapshot_id": str(snapshots[n].id)},
                    headers={"Idempotency-Key": "pilot-load-run"},
                )
                _, lease = measure(
                    web,
                    "POST",
                    base + "/internal/runner/lease",
                    json={"runner_id": "pilot"},
                    headers={"Authorization": "Bearer " + runner["token"]},
                )
                assert lease["run_id"] == run["id"]
                return duration, run["id"], runner, lease

            active = list(pool.map(register, range(PARALLELISM)))
            assert JobAttempt.objects.filter(status="leased").count() == PARALLELISM
            measurements["run_registration"].extend(item[0] for item in active)

            def read(n):
                p = projects[n % PROJECTS]
                web = sessions[n]
                finding_id = uuid.UUID(
                    hashlib.md5((str(p.id) + "1").encode(), usedforsecurity=False).hexdigest()
                )
                values = {}
                for label, url in [
                    ("portfolio", "/projects/portfolio"),
                    ("findings", f"/projects/{p.id}/findings"),
                    ("finding_detail", f"/findings/{finding_id}"),
                ]:
                    elapsed, value = measure(web, "GET", base + url)
                    if label == "portfolio":
                        assert value["total"] == (PROJECTS if n == USERS - 1 else 1)
                    if label == "findings":
                        assert len(value["results"]) == 100
                    if label == "finding_detail":
                        assert len(value["occurrences"]) == OBSERVATIONS_PER_FINDING
                    values[label] = elapsed
                return values

            for values in pool.map(read, range(USERS)):
                for key, value in values.items():
                    measurements[key].append(value)
            # Two batches of ten independent, connected SSE subscribers.
            for _ in range(2):
                measurements["sse"].extend(
                    pool.map(
                        lambda n: status_delay(sessions[n], base, active[n][1]), range(PARALLELISM)
                    )
                )
            # Lose one worker, expire only its lease, acquire one new generation.
            _, run_id, runner, lost = active[0]
            JobAttempt.objects.filter(id=lost["attempt_id"]).update(
                lease_expires_at=datetime.now(timezone.utc) - timedelta(seconds=1)
            )
            _, retry = measure(
                sessions[0],
                "POST",
                base + "/internal/runner/lease",
                json={"runner_id": "replacement"},
                headers={"Authorization": "Bearer " + runner["token"]},
            )
            assert retry["attempt_number"] == 2 and retry["run_id"] == run_id
            assert retry["fencing_token"] > lost["fencing_token"]
            with sessions[0].post(
                base + f"/internal/runner/attempts/{lost['attempt_id']}/heartbeat",
                json={},
                headers={"Authorization": "Bearer " + lost["capability"]},
                timeout=5,
            ) as stale:
                assert stale.status_code == 409
            assert JobAttempt.objects.filter(status="leased").count() == PARALLELISM
    finally:
        for web in sessions:
            web.close()
    stats = {name: distribution(values) for name, values in measurements.items()}
    thresholds = {
        "portfolio": 500,
        "findings": 500,
        "finding_detail": 500,
        "run_registration": 2000,
        "sse": 3000,
    }
    limits = {
        name: (stats[name]["max_ms"] if name == "run_registration" else stats[name]["p95_ms"])
        < limit
        for name, limit in thresholds.items()
    }
    result = {
        "measured_at": datetime.now(timezone.utc).isoformat(),
        "system": platform.platform(),
        "cpu_logical": os.cpu_count(),
        "projects": PROJECTS,
        "users": USERS,
        "concurrent_jobs": PARALLELISM,
        "findings": Finding.objects.count(),
        "observations": Observation.objects.count(),
        "http_concurrency": PARALLELISM,
        "latency": stats,
        "meets_targets": limits,
        "single_fenced_retry": True,
        "scope": "Loopback ASGI, local PostgreSQL, synthetic metadata and runner callbacks. Scanner processes and corporate network excluded.",
    }
    write_private(ROOT / ".local/evidence/pilot-load.json", result)
    print(json.dumps(result, indent=2))
    assert all(limits.values()), limits
