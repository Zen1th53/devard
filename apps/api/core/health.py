import socket

from botocore.exceptions import BotoCoreError, ClientError
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.db import DatabaseError, connection
from django.http import JsonResponse

from .storage import check_artifact_store


def live(request):
    return JsonResponse({"status": "ok"})


def ready(request):
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            cursor.fetchone()
        check_artifact_store()
        if settings.ORCHESTRATION == "temporal":
            host, port = settings.TEMPORAL_ADDRESS.rsplit(":", 1)
            with socket.create_connection((host.strip("[]"), int(port)), timeout=1):
                pass
        return JsonResponse({"status": "ready"})
    except (DatabaseError, ImproperlyConfigured, BotoCoreError, ClientError, OSError, ValueError):
        return JsonResponse({"status": "unavailable"}, status=503)
