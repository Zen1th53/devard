"""Do not let an optional live scanner alter deterministic test plans."""
import pytest


@pytest.fixture(autouse=True)
def isolate_optional_scanners(settings):
    settings.GITLEAKS_PROFILE = ""
    settings.SYFT_PROFILE = ""
    settings.GRYPE_PROFILE = ""


@pytest.fixture
def admission_scanner_profiles(monkeypatch):
    """Isolate operator profiles for admission fixtures that synthesize completed jobs."""
    from core import profile
    from django.utils import timezone

    built_at = timezone.now().isoformat()

    monkeypatch.setattr(profile, "gitleaks_profile", lambda: {"id": "fixture-gitleaks"})
    monkeypatch.setattr(profile, "inventory_profile", lambda name: {"id": "fixture-" + name, "database_built_at": built_at})
