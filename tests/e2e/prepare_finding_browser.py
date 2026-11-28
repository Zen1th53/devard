"""Prepare real scanner evidence for finding browser tests on the local acceptance stand.

Uses existing acceptance projects and authenticated APIs; never inserts findings or
scanner results. Requires running workers, CodeQL and the local GitLab connection.
The random Gitleaks string is a synthetic, never-issued credential.
"""
import io
import json
import os
import secrets
import string
import sys
import time
import uuid
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / 'apps/api')]


def main():
    os.chdir(ROOT)
    os.environ.update(json.loads((ROOT / '.local/dev-env.json').read_text()))
    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')
    import django
    django.setup()
    from core.models import Finding, Observation, Occurrence, PersonalCodeQLJob, ScanRun
    from django.conf import settings
    from django.contrib.auth import get_user_model
    from django.core.files.uploadedfile import SimpleUploadedFile
    from rest_framework.test import APIClient

    project = json.loads((ROOT / '.local/acceptance-state.json').read_text())['projects']['gitlab']
    proof_path = ROOT / '.local/evidence/browser-fixtures.json'
    proof = json.loads(proof_path.read_text()) if proof_path.exists() else {}
    fields = ('codeql_finding', 'context_finding', 'secret_finding')
    reusable = all(Finding.objects.filter(pk=proof.get(key)).exists() for key in fields)
    client = APIClient()
    client.force_authenticate(get_user_model().objects.get(pk=settings.CODEQL_PERSONAL_OWNER))
    base = f'/api/v1/projects/{project}'
    if not reusable:
        raw = io.BytesIO()
        with zipfile.ZipFile(raw, 'w') as archive:
            archive.writestr('demo.py', "from flask import Flask\napp = Flask(__name__)\nif __name__ == '__main__':\n    app.run(debug=True)\n")
            archive.writestr('context.py', '\n'.join(['# context'] * 14 + ['value = input()'] + ['# context'] * 7 + ['eval(value)'] + ['# context'] * 12) + '\n')
            synthetic = 'ghp_' + ''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
            archive.writestr('secret.env', '\n'.join(['# context'] * 315 + ['API_TOKEN="' + synthetic + '"'] + ['# context'] * 12) + '\n')
        uploaded = client.post(base + '/snapshots', {'archive': SimpleUploadedFile('browser-context.zip', raw.getvalue())}, format='multipart')
        assert uploaded.status_code == 201, uploaded.status_code
        snapshot = str(uploaded.data['id'])
        codeql = client.post(base + '/codeql', {'snapshot_id': snapshot}, format='json')
        assert codeql.status_code in (200, 201), codeql.status_code
        started = client.post(base + '/scan-runs', {'snapshot_id': snapshot, 'selected_scanners': ['semgrep', 'gitleaks']}, format='json', HTTP_IDEMPOTENCY_KEY=uuid.uuid4().hex)
        assert started.status_code == 201, started.status_code
        proof = {'project_id': project, 'snapshot_id': snapshot, 'codeql_job': str(codeql.data['id']), 'run_id': str(started.data['id'])}
        deadline = time.monotonic() + 780
        while time.monotonic() < deadline:
            job = PersonalCodeQLJob.objects.get(pk=proof['codeql_job'])
            run = ScanRun.objects.get(pk=proof['run_id'])
            if job.status not in ('queued', 'running') and not run.jobs.exclude(status__in=('succeeded', 'failed', 'cancelled', 'timed_out')).exists():
                break
            time.sleep(2)
        assert job.status == 'completed', ('CodeQL did not complete', job.status)
        assert not run.jobs.exclude(status='succeeded').exists(), 'Static scanner failed'
        for key, filename, rule in [('codeql_finding', 'demo.py', 'py/flask-debug'), ('context_finding', 'context.py', 'appsec.python.eval'), ('secret_finding', 'secret.env', 'github-pat')]:
            finding = Finding.objects.filter(project_id=project, path=filename, rule_id=rule).latest('created_at')
            proof[key] = str(finding.id)
    osv = Observation.objects.filter(attempt__job__scanner='osv', attempt__job__run__project_id=project).order_by('-created_at').first()
    assert osv, 'Run tests/e2e/source_checks_runtime.py to prepare actual OSV evidence'
    proof['osv_run_id'] = str(osv.attempt.job.run_id)
    proof_path.write_text(json.dumps(proof, indent=2))
    client.force_authenticate(get_user_model().objects.get(username='owner'))
    for occurrence in Occurrence.objects.filter(finding__project_id=project, observation__attempt__job__run__snapshot__origin__kind='gitlab').select_related('finding', 'observation__attempt__job__run__snapshot').order_by('-created_at'):
        location = occurrence.observation.location
        if not location.get('start_line'):
            continue
        snapshot = occurrence.observation.attempt.job.run.snapshot
        result = client.get(f'/api/v1/findings/{occurrence.finding_id}/line-history', {'snapshot_id': str(snapshot.id), 'path': occurrence.finding.path, 'line': location['start_line']})
        if result.status_code == 200 and result.data.get('commits'):
            history = {'finding_id': str(occurrence.finding_id), 'snapshot_id': str(snapshot.id), 'result': result.data}
            (ROOT / '.local/evidence/git-line-history.json').write_text(json.dumps(history, default=str, indent=2))
            print('Actual source, secret, CodeQL, OSV and GitLab history evidence ready')
            return
    raise RuntimeError('Import and scan an owned GitLab branch containing a source finding before the history browser test')


if __name__ == '__main__':
    main()
