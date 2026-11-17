import uuid

from django.http import Http404
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import accessible_projects
from .models import SBOM


class RunSBOM(APIView):
    def get(self, request, id):
        sbom = (
            SBOM.objects.filter(
                job__run_id=id, job__run__project__in=accessible_projects(request.user)
            )
            .select_related("job")
            .first()
        )
        if sbom is None:
            raise Http404
        return Response(
            {
                "id": sbom.id,
                "run_id": sbom.job.run_id,
                "artifact_id": sbom.artifact_id,
                "spec_version": sbom.spec_version,
                "component_count": sbom.component_count,
                "coverage": sbom.coverage,
                "warnings": sbom.warnings,
                "provenance": sbom.provenance,
            }
        )


class Components(APIView):
    def get(self, request, id):
        sbom = SBOM.objects.filter(
            id=id, job__run__project__in=accessible_projects(request.user)
        ).first()
        if sbom is None:
            raise Http404
        query = sbom.components.order_by("id")
        cursor = request.query_params.get("cursor")
        if cursor:
            try:
                query = query.filter(id__gt=uuid.UUID(cursor))
            except ValueError:
                raise ValidationError("Invalid cursor") from None
        name = request.query_params.get("name", "")
        if len(name) > 200:
            raise ValidationError("Search query too long")
        if name:
            query = query.filter(name__icontains=name)
        rows = list(query[:101])
        return Response(
            {
                "results": [
                    {
                        "id": c.id,
                        "ref": c.ref,
                        "name": c.name,
                        "version": c.version,
                        "purl": c.purl,
                        "licenses": c.licenses,
                    }
                    for c in rows[:100]
                ],
                "next_cursor": str(rows[99].id) if len(rows) > 100 else None,
            }
        )
