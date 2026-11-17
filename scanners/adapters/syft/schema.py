"""Offline-only official CycloneDX 1.7 validation (Apache-2.0 vendored schemas)."""

import hashlib
import json
from pathlib import Path

from jsonschema import Draft7Validator
from referencing import Registry, Resource

BASE = Path(__file__).with_name("schemas")
RESOURCES = [json.loads(p.read_text()) for p in sorted(BASE.glob("*.json"))]
REGISTRY = Registry().with_resources((doc["$id"], Resource.from_contents(doc)) for doc in RESOURCES)
VALIDATOR = Draft7Validator(
    next(doc for doc in RESOURCES if "bom-1.7" in doc["$id"]), registry=REGISTRY
)
SCHEMA_SHA256 = hashlib.sha256(
    b"".join(p.read_bytes() for p in sorted(BASE.glob("*.json")))
).hexdigest()


def validate(document):
    VALIDATOR.validate(document)
