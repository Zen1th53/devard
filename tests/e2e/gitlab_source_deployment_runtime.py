"""Build an imported acceptance/server.py and deploy its exact image on the owned TLS stand."""
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / 'apps/api'), str(ROOT / 'infra/dev')]
from configure_dast import ENV, LIMA, guest, podman, private_json  # noqa: E402


def main():
    os.environ.update(json.loads((ROOT / '.local/dev-env.json').read_text()))
    os.environ['DJANGO_SETTINGS_MODULE'] = 'config.settings'
    import django
    django.setup()
    from core.models import SourceSnapshot
    from core.storage import MAX_SOURCE, store
    sha = (ROOT / '.local/fixed-test-sha').read_text().strip()
    snapshot = SourceSnapshot.objects.filter(project_id='729614da-885a-44ee-a83a-fe38af20b76f', origin__commit_sha=sha).latest('created_at')
    state_path = ROOT / '.local/environment-fixture-state.json'
    state = json.loads(state_path.read_text())
    local = ROOT / '.local/source-deployment'
    local.mkdir(mode=0o700, exist_ok=True)
    archive = local / 'source.zip'
    with store().open(snapshot.object_key, MAX_SOURCE) as source:
        archive.write_bytes(source.read())
    home = guest('printenv', 'HOME').stdout.decode().strip()
    remote = home + '/.local/share/appsec/source-deployment'
    guest('mkdir', '-p', remote + '/runtime')
    guest('chmod', '700', remote)
    subprocess.run([str(LIMA), 'copy', str(archive), 'appsec:' + remote + '/source.zip'], env=ENV, check=True)
    lease = {'source': {'snapshot_id': str(snapshot.id), 'archive_sha256': snapshot.archive_sha256,
                        'input_path': 'imported-snapshot', 'repository': snapshot.origin['web_url'], 'commit_sha': sha},
             'build_profile': {'id': 'acceptance-python-tls-v1', 'stack': 'custom', 'workdir': 'acceptance',
                               'base_image': state['runtime_image'], 'timeout_seconds': 120,
                               'build_argv': ['python3', '-m', 'py_compile', 'server.py'], 'start_argv': ['python3', 'server.py']},
             'configuration': {'application': {'port': 8443}}}
    script = """import json,sys,shutil;sys.path.insert(0,'/workspace');from services.dast.source_build import build
p=json.load(sys.stdin);print(json.dumps(build(p['lease'],lambda _,dest:shutil.copyfile(p['archive'],dest))))"""
    built = json.loads(guest('python3', '-c', script, input=json.dumps({'lease':lease,'archive':remote+'/source.zip'}).encode()).stdout)
    manifest = {'repository': snapshot.origin['web_url'], 'commit_sha': sha, 'image_id': built['image_id'], 'deployment_id': 'owned-environment-tls-fixture'}
    private_json(local / 'deployment.json', manifest)
    for name in ('server.crt', 'server.key', 'deployment.json'):
        source = local / name if name == 'deployment.json' else ROOT / '.local/environment-fixture-tls' / name
        subprocess.run([str(LIMA), 'copy', str(source), 'appsec:' + remote + '/runtime/' + name], env=ENV, check=True)
        guest('chmod', '444', remote + '/runtime/' + name)
    guest('chmod', '755', remote + '/runtime')
    name = state['existing_tls_fixture_container']
    # Replace only the previously owned test service, retaining the approved URL and CA.
    podman('rm', '--force', name)
    host = state['allowed_cidrs'][0].split('/')[0]
    podman('run', '-d', '--name', name, '--pull=never', '--read-only', '--cap-drop=ALL',
           '--security-opt=no-new-privileges', '--memory=128m', '--pids-limit=64',
           '--publish', host + ':18089:8443', '--volume', remote + '/runtime:/runtime:ro,Z', built['image_id'])
    actual = json.loads(podman('inspect', name).stdout)[0]
    assert actual['Image'].removeprefix('sha256:') == built['image_id'].removeprefix('sha256:')
    assert actual['Config']['Labels']['org.opencontainers.image.revision'] == sha
    state['external_deployment_manifest'] = manifest
    state['tls_source_build'] = built
    private_json(state_path, state)
    private_json(ROOT / '.local/evidence/gitlab-source-deployment.json', {**built, 'container': name, 'source_built': True, 'runtime_image_verified': True})
    print(json.dumps({'sha':sha,'image_id':built['image_id'],'source_built':True,'runtime_image_verified':True}))


if __name__ == '__main__':
    main()
