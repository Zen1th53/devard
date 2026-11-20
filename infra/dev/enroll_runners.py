"""Enroll the local Linux worker per authorized project; never print a credential.

Run after migrations/control-plane startup, then resume_vm.py to copy mode-0600
credentials into the guest. Repeat to add newly created projects without rotating
existing usable identities. --project limits explicit enrollment to selected UUIDs.
"""

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--actor", default="owner")
    parser.add_argument("--project", action="append", default=[])
    args = parser.parse_args()
    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    sys.path.insert(0, str(ROOT / "apps/api"))
    import django

    django.setup()
    from core.authorization import accessible_projects, has_permission
    from core.runner_identities import ACTIONS, Rotate, Runners
    from core.runner_models import RunnerIdentity
    from django.contrib.auth import get_user_model
    from rest_framework.test import APIRequestFactory, force_authenticate

    actor = get_user_model().objects.get(username=args.actor)
    path = ROOT / ".local/runner-identities.json"
    previous = json.loads(path.read_text()) if path.exists() else []
    by_id = {r["id"]: r for r in previous}
    current = []
    projects = accessible_projects(actor)
    if args.project:
        projects = projects.filter(id__in=args.project)
    enrolled = 0
    for project in projects.order_by("id"):
        if not all(has_permission(actor, project, action) for action in ACTIONS):
            continue
        row = (
            RunnerIdentity.objects.filter(
                project=project, name="local-linux-runner", revoked_at__isnull=True
            )
            .order_by("-created_at")
            .first()
        )
        saved = by_id.get(str(row.id)) if row else None
        if saved and hashlib.sha256(saved["token"].encode()).hexdigest() == row.token_sha256:
            current.append(saved)
            continue
        request = APIRequestFactory().post(
            "/",
            {}
            if row
            else {
                "name": "local-linux-runner",
                "scanners": ["semgrep", "gitleaks", "syft", "grype"],
            },
            format="json",
        )
        force_authenticate(request, actor)
        response = (
            Rotate.as_view()(request, id=project.id, runner_id=row.id)
            if row
            else Runners.as_view()(request, id=project.id)
        )
        if response.status_code not in {200, 201}:
            raise SystemExit("Runner enrollment failed for authorized project")
        value = response.data
        current.append(
            {
                "id": str(value["runner"]["id"]),
                "token": value["token"],
                "scanners": value["runner"]["scanners"],
            }
        )
        enrolled += 1
    if args.project:
        selected = {r["id"] for r in current}
        selected_projects = {str(p.id) for p in projects}
        outside = (
            RunnerIdentity.objects.exclude(project_id__in=selected_projects)
            .filter(id__in=list(by_id), revoked_at__isnull=True)
            .values_list("id", flat=True)
        )
        current.extend(by_id[str(id)] for id in outside if str(id) not in selected)
    if not current:
        raise SystemExit("No authorized project scopes to enroll")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as output:
        json.dump(current, output, indent=2)
    path.chmod(0o600)
    print(
        f"Project-scoped Linux runner identities ready: {len(current)}; issued/rotated: {enrolled}. Credentials saved privately; run resume_vm.py next."
    )


if __name__ == "__main__":
    main()
