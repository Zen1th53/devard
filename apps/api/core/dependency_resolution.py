"""CI-attested native dependency graphs, bound to the authenticated pipeline's exact run."""

import hashlib
import json
from pathlib import PurePosixPath

from django.db import transaction
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response

from . import ci, ci_oidc
from .dependency_graphs import LOCKFILES
from .models import DependencyResolution, ScanRun
from .services import Conflict


def save(run_id, payload):
    if set(payload) != {"documents", "diagnostics", "producer"} or payload["producer"] != "maven-3.9.0-go-native-v1" or len(json.dumps(payload).encode()) > 900*1024:
        raise ValidationError("Invalid dependency resolution payload")
    documents = payload["documents"]
    if not isinstance(documents, dict) or len(documents) > 200 or not isinstance(payload["diagnostics"], list) or len(payload["diagnostics"]) > 100:
        raise ValidationError("Invalid dependency resolution entries")
    for path, raw in documents.items():
        file = PurePosixPath(path)
        if file.is_absolute() or ".." in file.parts or "\\" in path or file.name not in LOCKFILES or not isinstance(raw, str) or len(raw.encode()) > 512*1024:
            raise ValidationError("Invalid dependency graph path or size")
        if file.name.endswith('.json'):
            try:
                json.loads(raw)
            except (ValueError, RecursionError):
                raise ValidationError("Invalid dependency graph JSON") from None
    digest = hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    with transaction.atomic():
        run = ScanRun.objects.select_for_update().get(pk=run_id)
        row, created = DependencyResolution.objects.get_or_create(run=run,defaults={**payload,"sha256":digest})
        if not created and row.sha256 != digest:
            raise Conflict("Dependency evidence is immutable for this run")
    return Response({"sha256":digest,"documents":len(documents)},status=201 if created else 200)


class CIResolution(ci.Check):
    def post(self, request, id):
        result = super().get(request,id).data
        if not result.get('run_id'):
            raise Conflict('Wait for the immutable source run')
        return save(result['run_id'],request.data)


class OIDCResolution(ci_oidc.Check):
    def post(self, request, id, check_id):
        result = super().get(request,id,check_id).data
        if not result.get('run_id'):
            raise Conflict('Wait for the immutable source run')
        return save(result['run_id'],request.data)
