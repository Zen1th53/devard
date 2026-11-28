"""Requested scanner settings are frozen at approval and bounded at execution."""

from rest_framework import serializers

STRENGTHS = ["low", "medium", "high", "insane"]


def validate(value, scanners):
    if not isinstance(value, dict) or set(value) - set(scanners):
        raise serializers.ValidationError("Scanner settings must belong to selected scanners")
    result = {}
    for name, settings in value.items():
        allowed = {"timeout_seconds"} | (
            {"intensity"} if name == "zap" else {"template_groups"} if name == "nuclei" else set()
        )
        if not isinstance(settings, dict) or set(settings) - allowed:
            raise serializers.ValidationError("Unsupported scanner settings")
        settings = dict(settings)
        if "timeout_seconds" in settings and (
            type(settings["timeout_seconds"]) is not int
            or not 30 <= settings["timeout_seconds"] <= 7200
        ):
            raise serializers.ValidationError("Time limit must be between 30 and 7200 seconds")
        if "intensity" in settings and settings["intensity"] not in STRENGTHS:
            raise serializers.ValidationError("Invalid ZAP intensity")
        if "template_groups" in settings:
            groups = settings["template_groups"]
            if (
                not isinstance(groups, list)
                or len(groups) > 100
                or any(not isinstance(g, str) or not g or len(g) > 80 for g in groups)
                or len(groups) != len(set(groups))
            ):
                raise serializers.ValidationError("Invalid Nuclei template groups")
            if not groups:
                settings.pop("template_groups")
        result[name] = settings
    return result


def check_profiles(value, profiles):
    for name, options in value.items():
        profile = profiles[name].get("active", profiles[name])
        if options.get("timeout_seconds", 30) > profile.get("timeout_seconds", 1800):
            raise serializers.ValidationError(
                f"{name}: requested duration exceeds the infrastructure profile"
            )
        groups = options.get("template_groups", [])
        if groups and not set(groups) <= set(profile.get("template_groups", [])):
            raise serializers.ValidationError(
                "Nuclei groups are unavailable in the selected profile"
            )
