"""Digest-addressed registry input. Image files are inventoried; image entrypoints never run."""

import json
import os
import re
import subprocess
import tempfile
import uuid
from datetime import timedelta
from pathlib import Path

from django.db import transaction
from django.utils import timezone
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import authorize
from .external_sbom import admit
from .models import Project, RegistryImport
from .profile import inventory_profile
from .services import Conflict
from .storage import MAX_REPORT

REFERENCE = re.compile(r"([a-z0-9.-]+(?::[0-9]{1,5})?)/([a-z0-9]+(?:[._/-][a-z0-9]+)*)@sha256:([a-f0-9]{64})")


def registries():
    return set(os.environ.get("APPSEC_REGISTRY_HOSTS", "docker.io,ghcr.io,quay.io,registry.gitlab.com").split(","))


def metadata(row):
    return {"id": str(row.id), "reference": row.reference, "platform": row.platform, "status": row.status, "run_id": str(row.run_id) if row.run_id else None, "diagnostic_code": row.diagnostic_code, "created_at": row.created_at}


class Imports(APIView):
    def get(self, request, id):
        authorize(request.user, id, "run:read")
        return Response({"registry_hosts": sorted(registries()), "results": [metadata(row) for row in RegistryImport.objects.filter(project_id=id).order_by("-created_at")[:50]]})

    @transaction.atomic
    def post(self, request, id):
        project = authorize(request.user, id, "scan:run:static")
        authorize(request.user, id, "source:read")
        Project.objects.select_for_update().get(pk=id)
        reference = request.data.get("reference")
        platform = request.data.get("platform", "linux/arm64")
        key = request.headers.get("Idempotency-Key", "")
        if set(request.data) - {"reference", "platform"} or not isinstance(reference, str) or not (match := REFERENCE.fullmatch(reference)) or match[1] not in registries() or len(reference) > 600:
            raise ValidationError("Use an approved registry/repository@sha256:digest reference")
        if platform not in {"linux/amd64", "linux/arm64"} or not 1 <= len(key) <= 128:
            raise ValidationError("Platform and Idempotency-Key are required")
        previous = RegistryImport.objects.filter(project=project, idempotency_key=key).first()
        if previous:
            if previous.reference != reference or previous.platform != platform or previous.created_by_id != request.user.id:
                raise Conflict()
            return Response(metadata(previous))
        row = RegistryImport.objects.create(project=project, created_by=request.user, reference=reference, platform=platform, idempotency_key=key)
        return Response(metadata(row), status=201)


def inventory(reference, platform, profile, *, context=None):
    match = REFERENCE.fullmatch(reference)
    if not match or match[1] not in registries():
        raise ValueError("registry_not_allowed")
    executable = os.environ.get("APPSEC_DOCKER", "docker")
    context = context or os.environ.get("APPSEC_REGISTRY_DOCKER_CONTEXT", "default")
    command = [executable, "--context", context]
    name = "asoc-registry-inventory-" + uuid.uuid4().hex
    def docker(*args, timeout=60, stdout=subprocess.PIPE):
        return subprocess.run([*command, *args], check=True, stdout=stdout, stderr=subprocess.PIPE, timeout=timeout)
    with tempfile.TemporaryDirectory(prefix="asoc-registry-") as directory:
        root = Path(directory)
        # Registry credentials remain in the Docker client's credential store, outside the scanner.
        docker("pull", "--platform", platform, reference, timeout=300)
        info = json.loads(docker("image", "inspect", reference).stdout)[0]
        if info.get("Size", 2**40) > 1024**3 or not info.get("Id", "").startswith("sha256:"):
            raise ValueError("image_size_limit")
        docker("image", "save", "-o", str(root / "image.tar"), reference, timeout=120)
        archive = root / "image.tar"
        if archive.stat().st_size > 1200 * 1024**2:
            raise ValueError("image_archive_limit")
        archive.chmod(0o444)
        docker("pull", "--platform", profile.get("platform", "linux/arm64"), profile["image"], timeout=300)
        docker("create", "--name", name, "--platform", profile.get("platform", "linux/arm64"), "--network=none", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user=65534:65534", "--memory=2g", "--cpus=2", "--pids-limit=128", "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=1200m,mode=1777", "--entrypoint=/syft", profile["image"], "docker-archive:/image.tar", "--scope=all-layers", "-o", "cyclonedx-json", "--source-name=" + reference, "--source-version=" + info["Id"])
        try:
            docker("cp", str(archive), name + ":/image.tar", timeout=120)
            output = root / "sbom.json"
            with output.open("wb") as target:
                # Docker client output is a file; no image contents reach application logs.
                docker("start", "--attach", name, timeout=300, stdout=target)
            state = json.loads(docker("inspect", name).stdout)[0]["State"]
            if state.get("ExitCode") != 0 or output.stat().st_size > MAX_REPORT:
                raise ValueError("inventory_failed")
            report = output.read_bytes()
            return report, {"kind": "registry-image", "reference": reference, "image_id": info["Id"], "platform": platform, "inventory_image": profile["image"], "scope": "all-layers"}
        finally:
            subprocess.run([*command, "rm", "-fv", name], capture_output=True, timeout=30)


def process_next():
    now = timezone.now()
    with transaction.atomic():
        RegistryImport.objects.filter(status="running", deadline__lt=now).update(status="failed", diagnostic_code="worker_deadline", finished_at=now)
        row = RegistryImport.objects.select_for_update(skip_locked=True).filter(status="queued").order_by("created_at").first()
        if row is None:
            return False
        row.status, row.deadline = "running", now + timedelta(minutes=20)
        row.save(update_fields=["status", "deadline"])
    try:
        authorize(row.created_by, row.project_id, "scan:run:static")
        authorize(row.created_by, row.project_id, "source:read")
        profile = inventory_profile("syft")
        if not profile:
            raise ValueError("syft_profile_unavailable")
        report, provenance = inventory(row.reference, row.platform, profile)
        with transaction.atomic():
            Project.objects.select_for_update().get(pk=row.project_id)
            row = RegistryImport.objects.select_for_update().get(pk=row.pk)
            if row.status != "running" or row.deadline <= timezone.now():
                return True
            run, _ = admit(row.created_by, row.project_id, report, "registry-import-" + str(row.id), provenance=provenance)
            row.run, row.status, row.finished_at = run, "completed", timezone.now()
            row.save(update_fields=["run", "status", "finished_at"])
    except Exception:
        # Registry errors may contain credential-bearing URLs; never copy exception text to UI/logs.
        RegistryImport.objects.filter(pk=row.pk, status="running").update(status="failed", diagnostic_code="registry_inventory_failed", finished_at=timezone.now())
    return True
