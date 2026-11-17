"""Do not let an optional live scanner alter deterministic test plans."""
import pytest


@pytest.fixture(autouse=True)
def isolate_optional_scanners(settings):
    settings.GITLEAKS_PROFILE = ""
    settings.SYFT_PROFILE = ""
    settings.GRYPE_PROFILE = ""
