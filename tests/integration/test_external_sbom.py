import json

import pytest
from core import external_sbom
from core.execution import lease
from core.models import SBOM, SourceSnapshot
from django.core.files.uploadedfile import SimpleUploadedFile
from rest_framework.test import APIClient

from tests.integration.test_execution import job as job

pytestmark = pytest.mark.django_db


def document():
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "library", "bom-ref": "lodash", "name": "lodash", "version": "4.17.20", "purl": "pkg:npm/lodash@4.17.20"}]}


def test_external_sbom_enters_fenced_sca_queue_and_replays(job, monkeypatch):
    run, _, user, viewer = job
    monkeypatch.setattr(external_sbom, "inventory_profile", lambda scanner: {"id": "test", "scanner_version": "1", "rules_sha256": "a" * 64})
    client = APIClient()
    client.force_authenticate(user)
    path = f"/api/v1/projects/{run.project_id}/sbom-imports"
    def upload(doc):
        return client.post(path, {"sbom": SimpleUploadedFile("bom.json", json.dumps(doc).encode())}, HTTP_IDEMPOTENCY_KEY="sbom-test")
    result = upload(document())
    assert result.status_code == 201, result.data
    sbom = SBOM.objects.get(job__run_id=result.data["id"])
    assert sbom.provenance["scanner"] == "external-import"
    assert sbom.components.get().purl == "pkg:npm/lodash@4.17.20"
    assert upload(document()).status_code == 200
    assert upload({**document(), "version": 2}).status_code == 409
    assert SourceSnapshot.objects.filter(origin__kind="sbom").count() == 1
    claimed = lease("grype-test", ["grype"])
    assert claimed["run_id"] == result.data["id"]
    assert claimed["input_kind"] == "sbom"
    assert claimed["input_sha256"] == sbom.artifact.sha256
    client.force_authenticate(viewer)
    assert upload(document()).status_code == 403


def test_spdx_graph_and_duplicate_ids():
    doc = {"spdxVersion": "SPDX-2.3", "packages": [{"SPDXID": "SPDXRef-lib", "name": "lib", "versionInfo": "1", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:npm/lib@1"}]}], "relationships": [{"spdxElementId": "SPDXRef-root", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-lib"}]}
    normalized, rows, warnings, fmt = external_sbom.normalize(json.dumps(doc).encode())
    assert normalized["dependencies"] == [{"ref": "SPDXRef-root", "dependsOn": ["SPDXRef-lib"]}]
    assert rows[0]["ref"] == "SPDXRef-lib" and not warnings and fmt == "SPDX-2.3"
    doc["packages"] *= 2
    with pytest.raises(ValueError):
        external_sbom.normalize(json.dumps(doc).encode())
