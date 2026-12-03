import json
from pathlib import Path

import pytest
from core.management.commands import bootstrap_starter
from core.models import Organization, Project
from core.runner_models import RunnerIdentity
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import CommandError
from django.utils import timezone

pytestmark = pytest.mark.django_db(transaction=True)


def test_starter_is_idempotent_scoped_and_respects_revocation(tmp_path, monkeypatch):
    starter = tmp_path / "starter"
    starter.mkdir()
    admin = tmp_path / "admin.json"
    admin.write_text(json.dumps({"username": "starter-admin"}))
    get_user_model().objects.create_user(username="starter-admin", is_superuser=True)
    real_path = Path
    monkeypatch.setattr(
        bootstrap_starter,
        "Path",
        lambda p: (
            starter if p == "/starter" else admin if p == "/runtime/admin.json" else real_path(p)
        ),
    )
    monkeypatch.setattr("infra.production.configure.os.chown", lambda *args: None)
    call_command("bootstrap_starter")
    before = (starter / "identities.json").read_bytes()
    call_command("bootstrap_starter")
    assert (starter / "identities.json").read_bytes() == before
    assert (
        Organization.objects.count()
        == Project.objects.count()
        == RunnerIdentity.objects.count()
        == 1
    )
    row = RunnerIdentity.objects.get()
    assert row.project_id == Project.objects.get().id
    assert row.scanners == ["semgrep", "gitleaks", "syft", "grype"] and row.admission == "approved"
    (starter / "started-at").write_text(str(int(timezone.now().timestamp())))
    with pytest.raises(CommandError, match="heartbeat"):
        call_command("bootstrap_starter", check=True)
    row.last_seen_at = timezone.now()
    row.save()
    call_command("bootstrap_starter", check=True)
    row.revoked_at = timezone.now()
    row.save()
    with pytest.raises(CommandError, match="revoked"):
        call_command("bootstrap_starter")
    row.refresh_from_db()
    assert row.revoked_at is not None
