"""Link an existing Jira Data Center ticket using a project-scoped read credential."""

import os
import re
from pathlib import Path
from urllib.parse import urlencode

from django.conf import settings
from django.db import transaction
from django.utils import timezone
from rest_framework import serializers
from rest_framework.response import Response
from rest_framework.views import APIView

from .authorization import has_permission
from .integration_http import RemoteMissing, Unavailable, project_binding, read_json
from .models import AuditEvent, Finding
from .project_views import StrictInput
from .services import Conflict
from .tracker_models import JiraIssueLink
from .trackers import get_finding

NUMBER = re.compile(r"[1-9][0-9]{0,19}")
PROJECT_KEY = re.compile(r"[A-Z][A-Z0-9_]{0,39}")
ISSUE_KEY = re.compile(r"[A-Z][A-Z0-9_]{0,39}-[1-9][0-9]{0,19}")


def binding(finding):
    path = Path(os.environ.get("APPSEC_JIRA_CONFIG", settings.BASE_DIR / ".local/jira.json"))
    value = project_binding(path, finding.project)
    if value is None:
        return None
    try:
        if (
            not NUMBER.fullmatch(value["project_number"])
            or not PROJECT_KEY.fullmatch(value["project_key"])
            or not NUMBER.fullmatch(value["issue_type_id"])
        ):
            raise ValueError()
    except (ValueError, KeyError, TypeError):
        raise Unavailable() from None
    return value


def read_issue(config, key):
    try:
        return read_json(config, "/rest/api/2/issue/" + key, {"fields": "project,status"})
    except RemoteMissing:
        raise serializers.ValidationError("Issue is absent or inaccessible in Jira") from None


def verified(config, key):
    if key.rpartition("-")[0] != config["project_key"]:
        raise serializers.ValidationError("Issue key is outside this project")
    item = read_issue(config, key)
    try:
        project = item["fields"]["project"]
        status = item["fields"]["status"]["name"]
        if (
            item["key"] != key
            or not NUMBER.fullmatch(item["id"])
            or project["id"] != config["project_number"]
            or project["key"] != config["project_key"]
            or not 1 <= len(status) <= 100
            or not status.isprintable()
        ):
            raise ValueError
        return item["id"], status
    except (KeyError, ValueError, TypeError, AttributeError):
        raise Unavailable() from None


class LinkInput(StrictInput):
    key = serializers.RegexField(ISSUE_KEY, max_length=64)


def same_project(row, config):
    return config and (row.origin, row.project_number) == (
        config["origin"],
        config["project_number"],
    )


class FindingJira(APIView):
    def get(self, request, id):
        finding = get_finding(request.user, id)
        cfg = binding(finding)
        row = JiraIssueLink.objects.filter(finding=finding).first()
        allowed = has_permission(request.user, finding.project, "finding:triage")
        issue = None
        create_url = None
        if row:
            issue = {
                "key": row.issue_key,
                "status": row.status_label,
                "synced_at": row.last_synced_at,
                "url": row.origin + "/browse/" + row.issue_key if same_project(row, cfg) else None,
            }
        elif cfg and allowed:
            query = urlencode(
                {
                    "pid": cfg["project_number"],
                    "issuetype": cfg["issue_type_id"],
                    "summary": "AppSec finding " + str(finding.id),
                }
            )
            create_url = cfg["origin"] + "/secure/CreateIssueDetails!init.jspa?" + query
        return Response(
            {
                "configured": bool(cfg),
                "project_key": cfg["project_key"] if cfg else None,
                "can_manage": bool(allowed and cfg and (not row or same_project(row, cfg))),
                "issue": issue,
                "create_url": create_url,
            }
        )

    def post(self, request, id):
        finding = get_finding(request.user, id, "finding:triage")
        form = LinkInput(data=request.data)
        form.is_valid(raise_exception=True)
        key = form.validated_data["key"]
        if not ISSUE_KEY.fullmatch(key):
            raise serializers.ValidationError("Invalid issue key")
        cfg = binding(finding)
        if not cfg:
            raise Unavailable()
        read_started = timezone.now()
        number, label = verified(cfg, key)
        with transaction.atomic():
            Finding.objects.select_for_update().get(id=id)
            get_finding(request.user, id, "finding:triage")
            if cfg != binding(finding):
                raise Conflict("Jira binding changed")
            row = JiraIssueLink.objects.filter(finding=finding).first()
            if row and (not same_project(row, cfg) or row.issue_number != number):
                raise Conflict("Finding already linked to another Jira issue")
            if row and row.last_synced_at > read_started:
                return Response({"key": row.issue_key, "status": row.status_label})
            action = "jira.synced" if row else "jira.linked"
            if row is None:
                row = JiraIssueLink(
                    finding=finding,
                    origin=cfg["origin"],
                    project_number=cfg["project_number"],
                    issue_number=number,
                )
            row.issue_key = key
            row.status_label = label
            row.last_synced_at = timezone.now()
            row.save()
            AuditEvent.objects.create(
                project=finding.project, actor=request.user, action=action, resource_id=row.id
            )
        return Response({"key": key, "status": label})
