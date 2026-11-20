"""Actual manual ZIP Semgrep subset/exclusion acceptance; no CI profile changes."""

import io
import json
import os
import sys
import time
import uuid
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main():
    os.environ.update(json.loads((ROOT / ".local/dev-env.json").read_text()))
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    sys.path.insert(0, str(ROOT / "apps/api"))
    import django

    django.setup()
    from core import gates
    from core.models import Observation
    from core.services import create_run, upload_snapshot
    from django.contrib.auth import get_user_model
    from django.core.files.uploadedfile import SimpleUploadedFile

    owner = get_user_model().objects.get(username="owner")
    project_id = json.loads((ROOT / ".local/evidence/sbom.json").read_text())["project_id"]
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr("main.py", 'print("safe application")\n')
        archive.writestr("module/unsafe.py", "eval(value)\n")
    snapshot = upload_snapshot(
        owner, project_id, SimpleUploadedFile("preliminary.zip", stream.getvalue())
    )
    proofs = []
    for exclusions, rules in (([], None), (["module/*"], None), ([], ["appsec.python.shell"])):
        run, _ = create_run(
            owner,
            project_id,
            snapshot.id,
            "preliminary-" + uuid.uuid4().hex,
            ["semgrep"],
            exclusions,
            semgrep_rules=rules,
        )
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            run.refresh_from_db()
            if run.status in {"completed", "partial", "failed", "cancelled", "timed_out"}:
                break
            time.sleep(1)
        assert run.status == ("partial" if exclusions else "completed"), (str(run.id), run.status)
        assert list(run.jobs.values_list("scanner", flat=True)) == ["semgrep"]
        count = Observation.objects.filter(attempt__job__run=run).count()
        if exclusions or rules:
            assert count == 0
        else:
            assert Observation.objects.filter(
                attempt__job__run=run, location__rule_id="appsec.python.eval"
            ).exists()
        gate = gates.evaluate(owner, run.id)
        assert gate.status != "pass", gate.status
        proofs.append(
            {
                "run_id": str(run.id),
                "status": run.status,
                "coverage": run.coverage,
                "analysis_scope": run.profile["analysis_scope"],
                "excluded_paths": exclusions,
                "semgrep_rules": rules,
                "observations": count,
                "gate_status": gate.status,
            }
        )
    evidence = {
        "project_id": project_id,
        "snapshot_id": str(snapshot.id),
        "scanner": "semgrep",
        "runs": proofs,
    }
    (ROOT / ".local/evidence/preliminary.json").write_text(json.dumps(evidence, indent=2))
    print(json.dumps(evidence))


if __name__ == "__main__":
    main()
