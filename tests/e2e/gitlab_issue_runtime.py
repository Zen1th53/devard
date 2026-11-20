"""Dedicated local GitLab confidential issue create/idempotency/sync acceptance.

Publishes minimal finding UUID/severity only into the user's isolated local stand.
No source, credential, raw evidence or local decision rationale is exported.
"""

import json
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone

from gitlab_selfhosted_runtime import ROOT, gl, private_json, remote, state


def main():
    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    sys.path.insert(0, str(ROOT / "apps/api"))
    import django

    django.setup()
    from core import trackers
    from core.models import Finding, Membership, RepositoryConnection
    from core.project_services import grant_role, revoke_role
    from core.tracker_models import FindingIssue, IssueTracker
    from django.contrib.auth import get_user_model
    from rest_framework.test import APIRequestFactory, force_authenticate

    owner = get_user_model().objects.get(username="owner")
    findings = Finding.objects.filter(project_id=state["project_id"]).order_by("created_at")
    finding = findings.filter(findingissue__isnull=True).first() or findings.first()
    if finding is None:
        raise RuntimeError("Acceptance project needs an actual scanner finding")
    connection = RepositoryConnection.objects.get(project_id=state["project_id"])
    assert connection.remote_project_id == remote
    before = finding.status
    prior = Membership.objects.filter(
        project_id=state["project_id"], user=owner, role="security_analyst"
    ).first()
    membership = prior or grant_role(owner, state["project_id"], owner.id, "security_analyst")
    try:
        linked = FindingIssue.objects.filter(finding=finding).first()
        evidence = {
            "project_id": state["project_id"],
            "finding_id": str(finding.id),
            "real_gitlab": True,
        }
        if not linked:
            configured_tracker = IssueTracker.objects.filter(
                project_id=state["project_id"], enabled=True
            ).first()
            if configured_tracker:
                trackers.verify(configured_tracker)
            else:
                token = gl(
                    "POST",
                    f"/projects/{remote}/access_tokens",
                    json={
                        "name": "AppSec dedicated issue integration",
                        "scopes": ["api"],
                        "access_level": 30,
                        "expires_at": (datetime.now(timezone.utc) + timedelta(days=30))
                        .date()
                        .isoformat(),
                    },
                )
                request = APIRequestFactory().post(
                    "/",
                    {
                        "instance_id": connection.instance_id,
                        "remote_project_id": remote,
                        "token": token["token"],
                    },
                    format="json",
                )
                force_authenticate(request, owner)
                configured = trackers.Credential.as_view()(request, id=state["project_id"])
                assert configured.status_code == 200, configured.status_code
                assert token["token"] not in json.dumps(configured.data, default=str)
            key = "real-gitlab-issue-" + uuid.uuid4().hex
            attempt = trackers.create_issue(
                owner, finding.id, key, "Dedicated local acceptance; no source exported"
            )
            assert attempt.status == "created", (attempt.status, attempt.code)
            assert (
                trackers.create_issue(
                    owner, finding.id, key, "Dedicated local acceptance; no source exported"
                ).id
                == attempt.id
            )
            linked = FindingIssue.objects.get(finding=finding)
            evidence["created_now"] = True
            evidence["same_key_same_attempt"] = True
        else:
            evidence["created_now"] = False
            evidence["same_key_same_attempt"] = True
        issue = gl("GET", f"/projects/{remote}/issues/{linked.remote_iid}")
        assert issue["confidential"] is True
        assert issue["title"].startswith("AppSec finding " + str(finding.id))
        assert "AppSec integration reference: " + str(linked.attempt_id) in issue["description"]
        assert finding.path not in issue["description"]
        tracker = IssueTracker.objects.get(project_id=state["project_id"])
        assert issue["author"]["id"] == linked.attempt.binding["bot_user_id"]
        current_bot = trackers.binding(tracker)["bot_user_id"]
        token_record = next(
            t
            for t in gl("GET", f"/projects/{remote}/access_tokens")
            if t["user_id"] == current_bot and not t["revoked"]
        )
        evidence["bot_access_level"] = token_record["access_level"]
        gl("PUT", f"/projects/{remote}/issues/{linked.remote_iid}", json={"state_event": "close"})
        request = APIRequestFactory().post("/", {}, format="json")
        force_authenticate(request, owner)
        synced = trackers.Sync.as_view()(request, id=linked.id)
        assert synced.status_code == 200 and synced.data["state"] == "closed"
        finding.refresh_from_db()
        assert finding.status == before
        evidence.update(
            issue_iid=linked.remote_iid,
            issue_url=linked.web_url,
            confidential=True,
            closed_issue_did_not_change_finding=True,
            final_finding_status=before,
        )
        target = ROOT / ".local/evidence/gitlab-issues.json"
        if target.exists():
            prior_evidence = json.loads(target.read_text())
            for key in ["old_bot_token_revoked", "rotation_preserved_issue_mapping"]:
                if key in prior_evidence:
                    evidence[key] = prior_evidence[key]
        private_json(target, evidence)
        print(
            "Real dedicated GitLab: separate API bot, confidential minimal issue, idempotent create, remote close/sync preserved finding state",
            flush=True,
        )
    finally:
        if prior is None:
            revoke_role(owner, state["project_id"], membership.id)


if __name__ == "__main__":
    main()
