"""Read-only release evidence decision for an exact protected GitLab tag.

A passing protected-tag scan is not native GitLab release publication enforcement.
There is deliberately no release mutation endpoint until publication authority is
controlled. Never reuse branch or detached-MR evidence for a tag decision.
"""

import re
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
        params = request.query_params
        expected_sha = params.get("expected_sha")
        expected_pipeline = params.get("expected_pipeline_id")
        if (
            not tag
            or len(tag) > 200
            or set(params) - {"tag", "expected_sha", "expected_pipeline_id"}
            or any(len(params.getlist(key)) != 1 for key in params)
            or (expected_sha is not None and not gitlab.SHA.fullmatch(expected_sha))
            or (
                expected_pipeline is not None
                and not re.fullmatch(r"[1-9][0-9]{0,18}", expected_pipeline)
            )
        ):
            raise serializers.ValidationError("Invalid tag, expected SHA, or expected pipeline ID")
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
            return Response(result, headers={"Cache-Control": "no-store"})
        try:
            b = verified_binding(trust.connection)
            if not ci_oidc.trust_valid(trust):
                raise merge_broker.Rejected("ci_trust_changed")
            ci_oidc.verify_settings(trust, b)
            if not gitlab.allowed_ref(tag, b["allowed_refs"]):
                raise merge_broker.Rejected("ref_not_allowed")
            target = gitlab.get(b, "/repository/tags/" + quote(tag, safe=""))
            if not isinstance(target, dict) or not isinstance(target.get("commit"), dict):
                raise merge_broker.Rejected("remote_metadata_invalid")
            sha = target["commit"].get("id")
            if (
                target.get("name") != tag
                or target.get("protected") is not True
                or not isinstance(sha, str)
                or not gitlab.SHA.fullmatch(sha)
            ):
                raise merge_broker.Rejected("tag_not_protected")
            result["sha"] = sha
            if expected_sha is not None and expected_sha != sha:
                raise merge_broker.Rejected("expected_sha_changed")
            candidates = gitlab.get(
                b, "/pipelines?ref=" + quote(tag, safe="") + "&per_page=20&order_by=id&sort=desc"
            )
            if not isinstance(candidates, list):
                raise merge_broker.Rejected("pipeline_missing")
            pipeline = None
            # Same-name branch/tag pipelines must never be interchangeable.
            for candidate in candidates:
                if not isinstance(candidate, dict) or type(candidate.get("id")) is not int:
                    raise merge_broker.Rejected("pipeline_invalid")
                detail = gitlab.get(b, "/pipelines/" + str(candidate["id"]))
                if (
                    not isinstance(detail, dict)
                    or detail.get("id") != candidate["id"]
                    or type(detail.get("tag")) is not bool
                    or detail.get("ref") != tag
                ):
                    raise merge_broker.Rejected("pipeline_invalid")
                if detail["tag"]:
                    pipeline = detail
                    break
            if pipeline is None:
                raise merge_broker.Rejected("pipeline_missing")
            result["pipeline_id"] = pipeline["id"]
            if expected_pipeline is not None and int(expected_pipeline) != pipeline["id"]:
                raise merge_broker.Rejected("expected_pipeline_changed")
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
            job = gitlab.current_gate_job(b, pipeline["id"], sha, trust.runner_ids)
            check = (
                CICheck.objects.filter(
                    trust=trust, pipeline_id=pipeline["id"], job_id=job["id"], context=context
                )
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
            if job["runner"]["id"] != check.identity.get("runner_id"):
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
        return Response(result, headers={"Cache-Control": "no-store"})
