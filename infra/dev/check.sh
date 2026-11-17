#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
PYTHON=${APPSEC_PYTHON:-.venv/bin/python}
export PYTHONDONTWRITEBYTECODE=1
case "${1:---offline}" in
  --offline)
    "$PYTHON" tests/integration/check_design.py
    "$PYTHON" packages/contracts/generate_client.py --check
    "$PYTHON" -m pytest tests/unit -q -p no:cacheprovider
    .venv/bin/ruff check apps services scanners tests infra packages/contracts/generate_client.py
    ;;
  --postgres)
    "$PYTHON" apps/api/manage.py check
    "$PYTHON" apps/api/manage.py migrate --check
    "$PYTHON" -m pytest tests/integration -q -p no:cacheprovider
    ;;
  --real-e2e)
    test -n "${APPSEC_SCANNER_PROFILE:-}" || { echo 'INCOMPLETE: verified Linux scanner profile required' >&2; exit 2; }
    test "$(uname -s)" = Linux || { echo 'INCOMPLETE: run real E2E on the Linux integration host' >&2; exit 2; }
    "$PYTHON" infra/dev/source_manifest.py .local/evidence/h1-source-before.json
    "$PYTHON" tests/e2e/runtime_recovery.py
    APPSEC_REAL_E2E=1 pnpm --filter @appsec/web exec playwright test
    "$PYTHON" tests/e2e/restart_verify.py
    "$PYTHON" infra/dev/source_manifest.py .local/evidence/source-manifest.json
    ;;
  *) echo 'Usage: check.sh --offline|--postgres|--real-e2e' >&2; exit 2 ;;
esac
