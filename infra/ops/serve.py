"""Run production ASGI on loopback using an owner-only runtime file."""
import argparse
import os
import sys
from pathlib import Path

from infra.ops.common import ROOT, load_env
from infra.ops.runtime_policy import validate_runtime


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--env-file', type=Path, required=True)
    parser.add_argument('--workers', type=int, default=2)
    args = parser.parse_args()
    if not 1 <= args.workers <= 32:
        parser.error('workers must be between 1 and 32')
    load_env(args.env_file)
    validate_runtime(os.environ)
    os.environ['DJANGO_SETTINGS_MODULE'] = 'config.production'
    sys.path.insert(0, str(ROOT / 'apps/api'))
    import django
    django.setup()
    from django.core.management import call_command
    call_command('check', deploy=True, fail_level='ERROR')
    import uvicorn
    uvicorn.run('config.asgi:application', host='127.0.0.1', port=8000,
                workers=args.workers, proxy_headers=False, access_log=False)


if __name__ == '__main__':
    main()
