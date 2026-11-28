import pytest
from core.dast_scan_options import check_profiles, validate
from rest_framework.exceptions import ValidationError


@pytest.mark.parametrize(
    "options",
    [
        {"zap": {"intensity": "extreme"}},
        {"zap": {"timeout_seconds": True}},
        {"nuclei": {"template_groups": ["cves", "cves"]}},
        {"nikto": {"intensity": "high"}},
        {"zap": {"timeout_seconds": 7201}},
    ],
)
def test_invalid_scanner_settings_rejected(options):
    with pytest.raises(ValidationError):
        validate(options, ["zap", "nikto", "nuclei"])


def test_profile_limits_and_template_groups_are_enforced():
    profiles = {"zap": {"active": {"timeout_seconds": 60}}, "nuclei": {"template_groups": ["cves"]}}
    with pytest.raises(ValidationError):
        check_profiles({"zap": {"timeout_seconds": 61}}, profiles)
    with pytest.raises(ValidationError):
        check_profiles({"nuclei": {"template_groups": ["default-logins"]}}, profiles)
    check_profiles(
        {"zap": {"timeout_seconds": 60}, "nuclei": {"template_groups": ["cves"]}}, profiles
    )
