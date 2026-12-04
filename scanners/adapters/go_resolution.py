"""Native offline Go module resolution in an operator-pinned, isolated toolchain."""

import hashlib
import json
import re
from pathlib import PurePosixPath

from services.containers import process as subprocess

VERSION = re.compile(r"go(\d+\.\d+\.\d+)")
MODULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~+/-]{0,254}")
MOD_VERSION = re.compile(r"v[0-9][A-Za-z0-9.+-]{0,198}")
SCRIPT = 'go env GOVERSION && go list -m -json all'


def decode(raw):
    version, _, rest = raw.partition('\n')
    match = VERSION.fullmatch(version.strip())
    if not match:
        raise ValueError('go_toolchain_version_unverified')
    decoder, modules = json.JSONDecoder(), []
    main = 0
    while rest.strip():
        row, end = decoder.raw_decode(rest.lstrip())
        rest = rest.lstrip()[end:]
        if not isinstance(row, dict) or row.get('Error'):
            raise ValueError('go_module_resolution_failed')
        if row.get('Main'):
            main += 1
            continue
        actual = row.get('Replace', row)
        name, selected = actual.get('Path', ''), actual.get('Version', '')
        if not MODULE.fullmatch(name) or not MOD_VERSION.fullmatch(selected):
            # A local replacement has no immutable module version to query in OSV.
            raise ValueError('go_unversioned_replacement')
        modules.append({'name': name, 'version': selected})
        if len(modules) > 10000:
            raise ValueError('go_module_limit')
    if main != 1:
        raise ValueError('go_main_module_unverified')
    return match[1], sorted(modules, key=lambda item: (item['name'], item['version']))


def resolve(workspace, profile, heartbeat):
    config = profile.get('go_resolution')
    if not config:
        return {}, {}
    evidence, failures = {}, {}
    for source in sorted((workspace / 'selected').rglob('go.mod')):
        path = source.relative_to(workspace / 'selected').as_posix()
        heartbeat()
        cmd = [
            'podman', 'run', '--rm', '--pull=never', '--network=none', '--read-only',
            '--cap-drop=ALL', '--security-opt=no-new-privileges', '--user=1000:1000',
            '--cpus=1', '--memory=512m', '--pids-limit=128', '--timeout=25',
            '--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=128m,mode=1777',
            '--volume', str(workspace / 'input') + ':/input:ro,Z',
            '--workdir', '/input/' + str(PurePosixPath(path).parent),
            '--env=GOTOOLCHAIN=local', '--env=GOPROXY=off', '--env=GOSUMDB=off',
            '--env=GOWORK=off', '--env=GOFLAGS=-mod=readonly', '--env=GOCACHE=/tmp/cache',
            '--env=GOPATH=/tmp/gopath', '--env=GOMODCACHE=/go/pkg/mod', '--env=HOME=/tmp',
            '--entrypoint=/bin/sh', config['image'], '-c', SCRIPT,
        ]
        try:
            # Bound both output and lifetime, including failures of the module resolver.
            import tempfile

            with tempfile.TemporaryFile() as output:
                result = subprocess.run(cmd, stdout=output, stderr=subprocess.DEVNULL, timeout=30)
                if result.returncode or output.tell() > 512 * 1024:
                    raise ValueError('go_dependencies_unavailable_offline')
                output.seek(0)
                version, modules = decode(output.read().decode())
            if version != config['go_version']:
                raise ValueError('go_toolchain_version_changed')
            evidence[path] = {
                'source_sha256': hashlib.sha256(source.read_bytes()).hexdigest(),
                'image': config['image'], 'go_version': version, 'modules': modules,
            }
            text = 'module asoc.invalid/resolved\n\ngo ' + version + '\n\nrequire (\n'
            text += ''.join('  ' + m['name'] + ' ' + m['version'] + '\n' for m in modules)
            text += ')\n'
            source.chmod(0o644)
            source.write_text(text)
            source.chmod(0o444)
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            failures[path] = str(exc) if isinstance(exc, ValueError) else 'go_resolution_failed'
    return evidence, failures


def validate(evidence, sources, profile):
    if not isinstance(evidence, dict) or len(evidence) > 100:
        raise ValueError('invalid_go_resolution')
    config = profile.get('go_resolution')
    validated = {}
    for path, item in evidence.items():
        if (
            not config or path not in sources or PurePosixPath(path).name != 'go.mod'
            or not isinstance(item, dict)
            or set(item) != {'source_sha256', 'image', 'go_version', 'modules'}
            or item['source_sha256'] != hashlib.sha256(sources[path]).hexdigest()
            or item['image'] != config['image'] or item['go_version'] != config['go_version']
            or not isinstance(item['modules'], list) or len(item['modules']) > 10000
        ):
            raise ValueError('unbound_go_resolution')
        packages = {('stdlib', item['go_version'])}
        for module in item['modules']:
            if (not isinstance(module, dict) or set(module) != {'name', 'version'}
                    or not isinstance(module['name'], str) or not MODULE.fullmatch(module['name'])
                    or not isinstance(module['version'], str) or not MOD_VERSION.fullmatch(module['version'])):
                raise ValueError('invalid_resolved_go_module')
            packages.add((module['name'], module['version'].removeprefix('v')))
        validated[path] = packages
    return validated
