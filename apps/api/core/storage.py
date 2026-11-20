"""Artifact bytes port. Domain rows and authorization never depend on storage URLs."""

import hashlib
import os
import re
import shutil
import tempfile
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlparse

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured

MAX_SOURCE = 250 * 1024 * 1024
MAX_REPORT = 20 * 1024 * 1024
KEY = re.compile(r"^(snapshots/[a-f0-9]{32}\.zip|reports/[a-f0-9]{32}\.json)$")


def validate_key(key):
    if not isinstance(key, str) or not KEY.fullmatch(key):
        raise ValueError("Invalid server artifact key")


class LocalStorage:
    def path(self, key):
        validate_key(key)
        return Path(settings.ARTIFACT_ROOT) / key

    def put_file(self, key, path):
        destination = self.path(key)
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        target = destination.open("xb")
        try:
            with target, Path(path).open("rb") as source:
                shutil.copyfileobj(source, target, 64 * 1024)
            destination.chmod(0o600)
        except BaseException:
            destination.unlink(missing_ok=True)
            raise

    def open(self, key, limit):
        path = self.path(key)
        if path.is_symlink() or path.stat().st_size > limit:
            raise ValueError("Invalid artifact size/type")
        return path.open("rb")

    def delete(self, key):
        self.path(key).unlink(missing_ok=True)


class S3Storage:
    def __init__(self, *, probe=False):
        import boto3
        from botocore.config import Config

        endpoint = settings.S3_ENDPOINT
        parsed = urlparse(endpoint)
        if (
            not endpoint
            or not settings.S3_ACCESS_KEY
            or not settings.S3_SECRET_KEY
            or (
                parsed.scheme != "https"
                and not (
                    settings.S3_LOCAL_HTTP
                    and parsed.scheme == "http"
                    and parsed.hostname in {"127.0.0.1", "localhost"}
                )
            )
        ):
            raise ImproperlyConfigured("Explicit S3 endpoint/credentials and TLS required")
        self.bucket = settings.S3_BUCKET
        self.client = boto3.client(
            "s3",
            endpoint_url=endpoint,
            aws_access_key_id=settings.S3_ACCESS_KEY,
            aws_secret_access_key=settings.S3_SECRET_KEY,
            region_name="us-east-1",
            config=Config(
                signature_version="s3v4",
                s3={"addressing_style": "path"},
                connect_timeout=1 if probe else 5,
                read_timeout=1 if probe else 30,
                retries={"max_attempts": 0 if probe else 2},
                request_checksum_calculation="when_required",
                response_checksum_validation="when_required",
            ),
        )

    def put_file(self, key, path):
        validate_key(key)
        path = Path(path)
        digest_state = hashlib.sha256()
        with path.open("rb") as source:
            while chunk := source.read(64 * 1024):
                digest_state.update(chunk)
        digest = digest_state.hexdigest()
        with path.open("rb") as source:
            self.client.put_object(
                Bucket=self.bucket,
                Key=key,
                Body=source,
                ContentLength=path.stat().st_size,
                Metadata={"sha256": digest},
                IfNoneMatch="*",
                ContentType="application/zip" if key.endswith(".zip") else "application/json",
            )

    def open(self, key, limit):
        from botocore.exceptions import ClientError

        validate_key(key)
        try:
            response = self.client.get_object(Bucket=self.bucket, Key=key)
        except ClientError as error:
            if error.response["Error"]["Code"] in {"NoSuchKey", "404"}:
                raise FileNotFoundError(key) from None
            raise
        if response["ContentLength"] > limit:
            response["Body"].close()
            raise ValueError("Artifact size limit exceeded")
        return response["Body"]

    def delete(self, key):
        validate_key(key)
        self.client.delete_object(Bucket=self.bucket, Key=key)


def store():
    if settings.STORAGE_BACKEND == "local":
        return LocalStorage()
    if settings.STORAGE_BACKEND == "s3":
        return S3Storage()
    raise ImproperlyConfigured("Unknown artifact storage backend")


def check_artifact_store():
    if settings.STORAGE_BACKEND == "s3":
        storage = S3Storage(probe=True)
        try:
            storage.client.head_bucket(Bucket=storage.bucket)
        finally:
            storage.client.close()
    elif settings.STORAGE_BACKEND == "local":
        root = Path(settings.ARTIFACT_ROOT)
        while not root.exists() and root.parent != root:
            root = root.parent
        if not root.is_dir() or not os.access(root, os.W_OK | os.X_OK):
            raise OSError("Artifact directory unavailable")
    else:
        raise ImproperlyConfigured("Unknown artifact storage backend")


def read_bytes(key, limit):
    with store().open(key, limit) as source:
        data = source.read(limit + 1)
        if len(data) > limit:
            raise ValueError("Artifact size limit exceeded")
        return data


@contextmanager
def seekable(key, limit):
    with store().open(key, limit) as source:
        if getattr(source, "seekable", lambda: False)():
            yield source
        else:
            with tempfile.SpooledTemporaryFile(max_size=1024 * 1024) as target:
                count = 0
                while chunk := source.read(64 * 1024):
                    count += len(chunk)
                    if count > limit:
                        raise ValueError("Artifact size limit exceeded")
                    target.write(chunk)
                target.seek(0)
                yield target
