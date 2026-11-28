"""Shared database-backed password retry budget, consistent across API workers."""

import hashlib
import hmac
from datetime import timedelta

from django.conf import settings
from django.contrib.auth import authenticate
from django.db import transaction
from django.utils import timezone

from .models import PasswordLoginWindow

WINDOW = timedelta(minutes=5)
MAX_FAILURES = 10


def check_credentials(request, username, password):
    key = hmac.new(settings.SECRET_KEY.encode(), username.casefold().encode(), hashlib.sha256).hexdigest()
    now = timezone.now()
    with transaction.atomic():
        PasswordLoginWindow.objects.get_or_create(key=key, defaults={'started_at': now})
        row = PasswordLoginWindow.objects.select_for_update().get(key=key)
        if now >= row.started_at + WINDOW:
            row.started_at, row.failures = now, 0
        if row.failures >= MAX_FAILURES:
            return None, max(1, int((row.started_at + WINDOW - now).total_seconds()))
        user = authenticate(request, username=username, password=password)
        row.failures = 0 if user else row.failures + 1
        row.save(update_fields=['started_at', 'failures'])
        return user, 0
