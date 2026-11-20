"""Read-only release evidence decision for an exact protected GitLab tag.

A passing protected-tag scan is not native GitLab release publication enforcement.
There is deliberately no release mutation endpoint until publication authority is
controlled. Never reuse branch or detached-MR evidence for a tag decision.
"""

from urllib.parse import quote

from django.utils import timezone
from rest_framework import serializers
from rest_framework.response import Response
from rest_framework.views import APIView

from . import ci_oidc, gitlab, merge_broker
from .authorization import authorize
from .models import CICheck, CITrust
from .repositories import verified_binding


class Decision(APIView):
    def get(self, request, id):
        project = authorize(request.user, id, "gate:read")
        tag = request.query_params.get("tag", "")
        if (
            not tag
            or len(tag) > 200
            or set(request.query_params) != {"tag"}
            or len(request.query_params.getlist("tag")) != 1
        ):
            raise serializers.ValidationError("One tag parameter is required (max 200)")
        result = {
            "tag": tag,
            "sha": None,
            "pipeline_id": None,
            "gate_id": None,
            "expires_at": None,
            "allowed": False,
            "publication_enforced": False,
            "checked_at": timezone.now(),
            "code": "ci_trust_missing",
        }
        trust = (
            CITrust.objects.select_related("connection").filter(connection__project=project).first()
        )
        if trust is None:
            return Response(result)
        try:
            b = verified_binding(trust.connection)
            if not ci_oidc.trust_valid(trust):
                raise merge_broker.Rejected("ci_trust_changed")
            ci_oidc.verify_settings(trust, b)
            if not gitlab.allowed_ref(tag, b["allowed_refs"]):
                raise merge_broker.Rejected("ref_not_allowed")
            target = gitlab.get(b, "/repository/tags/" + quote(tag, safe=""))
            sha = target.get("commit", {}).get("id")
            if (
                target.get("name") != tag
                or target.get("protected") is not True
                or not isinstance(sha, str)
                or not gitlab.SHA.fullmatch(sha)
            ):
                raise merge_broker.Rejected("tag_not_protected")
            result["sha"] = sha
            candidates = gitlab.get(
                b, "/pipelines?ref=" + quote(tag, safe="") + "&per_page=20&order_by=id&sort=desc"
            )
            if not isinstance(candidates, list):
                raise merge_broker.Rejected("pipeline_missing")
            pipeline = None
            # Same-name branch/tag pipelines must never be interchangeable.
            for candidate in candidates:
                if type(candidate.get("id")) is not int:
                    raise merge_broker.Rejected("pipeline_invalid")
                detail = gitlab.get(b, "/pipelines/" + str(candidate["id"]))
                if detail.get("tag") is True and detail.get("ref") == tag:
                    pipeline = detail
                    break
            if pipeline is None:
                raise merge_broker.Rejected("pipeline_missing")
            result["pipeline_id"] = pipeline["id"]
            if pipeline.get("status") != "success":
                raise merge_broker.Rejected("pipeline_not_success")
            context = {
                "instance_url": b["url"],
                "remote_project_id": b["project_id"],
                "pipeline_id": pipeline["id"],
                "ref": tag,
                "ref_type": "tag",
                "source": "push",
                "commit_sha": sha,
            }
            gitlab.verify_protected_tag(b, context)
            check = (
                CICheck.objects.filter(trust=trust, pipeline_id=pipeline["id"], context=context)
                .select_related("gate__policy", "policy", "source_import")
                .first()
            )
            if not check or not check.gate_id:
                raise merge_broker.Rejected("gate_missing")
            if (
                check.trust_revision != trust.revision
                or check.source_import.connection_revision != trust.connection_revision
                or check.gate.run_id != check.source_import.run_id
            ):
                raise merge_broker.Rejected("ci_trust_changed")
            job = gitlab.get(b, "/jobs/" + str(check.job_id))
            if (
                job.get("status") != "success"
                or job.get("name") != "appsec_gate"
                or job.get("allow_failure") is not False
                or job.get("pipeline", {}).get("id") != pipeline["id"]
                or job.get("commit", {}).get("id") != sha
                or job.get("runner", {}).get("id") not in trust.runner_ids
                or job.get("runner", {}).get("id") != check.identity.get("runner_id")
            ):
                raise merge_broker.Rejected("job_not_success")
            merge_broker.gate_valid(check.gate, project, check)
            result.update(
                allowed=True,
                code="release_evidence_pass",
                gate_id=check.gate_id,
                expires_at=check.gate.expires_at,
            )
        except (merge_broker.Rejected, gitlab.FetchError) as exc:
            result["code"] = exc.code
        return Response(result)
