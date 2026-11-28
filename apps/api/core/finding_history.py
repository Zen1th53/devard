"""Commit attribution for recorded source lines. Blame is evidence, not proof of defect introduction."""

from urllib.parse import quote, urlencode

from rest_framework.response import Response

from . import gitlab
from .execution import sources_for
from .finding_enrichment import Source
from .models import RepositoryConnection, SourceSnapshot


def attribution(snapshot, path, line):
    origin = snapshot.origin
    unavailable = {"status": "unknown", "commits": [], "introduction_confirmed": False}
    if origin.get("kind") != "gitlab" or not gitlab.SHA.fullmatch(
        str(origin.get("commit_sha", ""))
    ):
        return {**unavailable, "reason": "snapshot_has_no_git_history"}
    connection = RepositoryConnection.objects.filter(project=snapshot.project).first()
    if (
        connection is None
        or connection.web_url != origin.get("web_url")
        or connection.remote_project_id != origin.get("remote_project_id")
    ):
        return {**unavailable, "reason": "repository_binding_changed"}
    try:
        binding = gitlab.binding(snapshot.project_id, connection.secret_ref)
        if binding["project_id"] != connection.remote_project_id:
            return {**unavailable, "reason": "repository_binding_changed"}
        ref = origin.get("ref")
        if not isinstance(ref, str) or not gitlab.allowed_ref(ref, binding["allowed_refs"]):
            return {**unavailable, "reason": "ref_not_allowed"}
        data = sources_for(snapshot, lambda name: name == path).get(path, b"")
        lines = data.decode("utf-8").splitlines()
        if not 1 <= line <= len(lines):
            return {**unavailable, "reason": "source_line_unavailable"}
        rows = gitlab.get(
            binding,
            "/repository/files/"
            + quote(path, safe="")
            + "/blame?"
            + urlencode({"ref": origin["commit_sha"], "range[start]": line, "range[end]": line}),
        )
        if (
            not isinstance(rows, list)
            or len(rows) != 1
            or rows[0].get("lines") != [lines[line - 1]]
        ):
            return {**unavailable, "reason": "blame_does_not_match_snapshot"}
        commit = rows[0].get("commit", {})
        sha = commit.get("id")
        if not isinstance(sha, str) or not gitlab.SHA.fullmatch(sha):
            return {**unavailable, "reason": "invalid_commit_evidence"}
        return {
            "status": "observed",
            "snapshot_commit": origin["commit_sha"],
            "path": path,
            "line": line,
            "introduction_confirmed": False,
            "evidence": "gitlab_blame_exact_snapshot",
            "commits": [
                {
                    "sha": sha,
                    "authored_at": str(commit.get("authored_date", ""))[:50],
                    "url": connection.web_url + "/-/commit/" + sha,
                }
            ],
        }
    except (gitlab.FetchError, ValueError, OSError, TypeError, KeyError, AttributeError):
        return {**unavailable, "reason": "git_history_unavailable"}


class History(Source):
    def get(self, request, id):
        # Reuse the source endpoint's project permission and finding/snapshot/path checks.
        coordinates = super().get(request, id).data
        snapshot = SourceSnapshot.objects.get(id=coordinates["snapshot_id"])
        return Response(attribution(snapshot, coordinates["path"], coordinates["line"]))
