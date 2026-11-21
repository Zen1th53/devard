"""Enrich the newest SCA observations visible on a finding with cached public feed data."""

from rest_framework.response import Response
from rest_framework.views import APIView

from integrations.advisories.catalog import CVE, lookup

from .models import Occurrence
from .trackers import get_finding


class FindingAdvisories(APIView):
    def get(self, request, id):
        finding = get_finding(request.user, id)
        locations = (
            Occurrence.objects.filter(
                finding=finding, observation__attempt__job__scanner__in=["grype", "trivy", "osv"]
            )
            .order_by("-created_at", "-id")
            .values_list("observation__location", flat=True)[:16]
        )
        ids = set()
        for location in locations:
            aliases = location.get("aliases", [])
            values = [
                location.get("vulnerability_id"),
                *(aliases if isinstance(aliases, list) else []),
            ]
            ids.update(value for value in values if isinstance(value, str) and CVE.fullmatch(value))
        return Response(lookup(sorted(ids)[:64]))
