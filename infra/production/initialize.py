"""Idempotent storage, workflows and first administrator initialization."""

import json
from pathlib import Path

from asgiref.sync import sync_to_async
from django.conf import settings
from temporalio.api.workflowservice.v1 import DescribeNamespaceRequest, RegisterNamespaceRequest
from temporalio.client import Client
from temporalio.service import RPCError, RPCStatusCode


def provision():
    import boto3
    from botocore.exceptions import ClientError
    from core.models import ExternalIdentity, SystemAuditEvent
    from django.contrib.auth import get_user_model
    from django.db import transaction

    client = boto3.client(
        "s3",
        endpoint_url=settings.S3_ENDPOINT,
        aws_access_key_id=settings.S3_ACCESS_KEY,
        aws_secret_access_key=settings.S3_SECRET_KEY,
        region_name="us-east-1",
    )
    try:
        client.head_bucket(Bucket=settings.S3_BUCKET)
    except ClientError as error:
        if error.response["ResponseMetadata"]["HTTPStatusCode"] != 404:
            raise
        client.create_bucket(Bucket=settings.S3_BUCKET)
    admin = json.loads(Path("/runtime/admin.json").read_text())
    with transaction.atomic():
        users = get_user_model()
        existing = users.objects.select_for_update().filter(is_superuser=True, is_active=True)
        if existing.exists():
            return
        if users.objects.filter(username=admin["username"]).exists():
            raise ValueError(
                "Bootstrap username exists without administrator rights; operator review required"
            )
        user = users.objects.create_user(
            username=admin["username"], password=None, is_superuser=True
        )
        if settings.AUTH_MODE == "local":
            from django.contrib.auth.hashers import identify_hasher

            encoded = admin.get("password_hash", "")
            if identify_hasher(encoded).algorithm != "pbkdf2_sha256":
                raise ValueError("A valid bootstrap password hash is required")
            user.password = encoded
            user.save(update_fields=["password"])
        if admin.get("subject"):
            ExternalIdentity.objects.create(
                user=user, issuer=settings.OIDC_ISSUER, subject=admin["subject"]
            )
        SystemAuditEvent.objects.create(
            actor=user,
            action="system_administrator.bootstrapped",
            resource=str(user.pk),
            reason="Initial production deployment with configured authentication",
            changes={"system_role": "administrator", "source": "production_bootstrap"},
        )


async def initialize():
    client = await Client.connect(settings.TEMPORAL_ADDRESS)
    try:
        await client.workflow_service.describe_namespace(
            DescribeNamespaceRequest(namespace=settings.TEMPORAL_NAMESPACE)
        )
    except RPCError as error:
        if error.status != RPCStatusCode.NOT_FOUND:
            raise
        request = RegisterNamespaceRequest(
            namespace=settings.TEMPORAL_NAMESPACE, description="Devard production workflows"
        )
        request.workflow_execution_retention_period.seconds = 30 * 86400
        await client.workflow_service.register_namespace(request)
    await sync_to_async(provision)()
    print("Artifact bucket, Temporal namespace and first administrator verified")
