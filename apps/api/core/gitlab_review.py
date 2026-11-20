"""Pin an operator-requested MR snapshot using only the configured target project."""

from urllib.parse import quote

from . import gitlab


def capture(binding, iid, mode):
    if type(iid) is not int or iid < 1 or mode not in {"head", "merge", "train"}:
        raise gitlab.FetchError("mr_context_changed")
    ref = f"refs/merge-requests/{iid}/{mode}"
    if not gitlab.allowed_ref(ref, binding["allowed_refs"]):
        raise gitlab.FetchError("ref_not_allowed")
    mr = gitlab.get(binding, f"/merge_requests/{iid}")
    if not isinstance(mr, dict):
        raise gitlab.FetchError("mr_context_changed")
    source_id = mr.get("source_project_id")
    source_sha = mr.get("sha")
    target_branch = mr.get("target_branch")
    if (
        mr.get("state") != "opened"
        or mr.get("iid") != iid
        or mr.get("target_project_id") != binding["project_id"]
        or type(source_id) is not int
        or source_id < 1
        or not isinstance(source_sha, str)
        or not gitlab.SHA.fullmatch(source_sha)
        or not gitlab.allowed_ref(mr.get("source_branch"), ["*"])
        or not gitlab.allowed_ref(target_branch, binding["allowed_refs"])
    ):
        raise gitlab.FetchError("mr_context_changed")
    target = gitlab.get(binding, "/repository/branches/" + quote(target_branch, safe=""))
    target_sha = target.get("commit") if isinstance(target, dict) else None
    target_sha = target_sha.get("id") if isinstance(target_sha, dict) else None
    if (
        not isinstance(target_sha, str)
        or not gitlab.SHA.fullmatch(target_sha)
        or target.get("name") != target_branch
        or target.get("protected") is not True
    ):
        raise gitlab.FetchError("mr_target_unverified")
    result = {
        "iid": iid,
        "ref": ref,
        "source_project_id": source_id,
        "source_ref": mr["source_branch"],
        "source_sha": source_sha,
        "target_ref": target_branch,
        "target_sha": target_sha,
        "analyzed_sha": source_sha,
        "mode": "head" if mode == "head" else "synthetic",
    }
    if mode != "head":
        head = mr.get("head_pipeline")
        pipeline_id = head.get("id") if isinstance(head, dict) else None
        if type(pipeline_id) is not int or pipeline_id < 1:
            raise gitlab.FetchError("mr_pipeline_unverified")
        data = gitlab.get(binding, f"/pipelines/{pipeline_id}")
        linked = gitlab.get(binding, f"/merge_requests/{iid}/pipelines?per_page=100")
        sha = data.get("sha") if isinstance(data, dict) else None
        if (
            not isinstance(sha, str)
            or not gitlab.SHA.fullmatch(sha)
            or sha == source_sha
            or head.get("sha") != sha
            or data.get("project_id") != binding["project_id"]
            or data.get("id") != pipeline_id
            or data.get("source") != "merge_request_event"
            or data.get("ref") != ref
            or data.get("tag") is not False
            or not isinstance(linked, list)
            or not any(
                isinstance(p, dict) and p.get("id") == pipeline_id and p.get("sha") == sha
                for p in linked
            )
        ):
            raise gitlab.FetchError("mr_pipeline_unverified")
        result.update(analyzed_sha=sha, pipeline_id=pipeline_id)
    return result
