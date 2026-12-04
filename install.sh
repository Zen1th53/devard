#!/bin/sh
# Download/build tooling is transient. The long-lived appliance never gets the host socket.
set -eu
case "${1:-}" in --help|-h)
  echo 'Optional VM-in-Docker installer; existing native/Compose/Helm methods are retained.'
  echo 'Usage: sh install.sh --domain devard.your-company.tld [--admin-username NAME]'
  echo 'Requires Linux Docker Engine (amd64/arm64); no host package manager or systemd required.'
  exit 0;;
esac
DOMAIN=
ADMIN=devard-admin
while [ "$#" -gt 0 ]; do
  case "$1" in
    --domain|--admin-username)
      [ "$#" -ge 2 ] && [ -n "$2" ] || { echo "Missing value for $1" >&2; exit 2; }
      if [ "$1" = --domain ]; then DOMAIN=$2; else ADMIN=$2; fi
      shift 2;;
    *) echo "Unknown option: $1" >&2; exit 2;;
  esac
done
[ -n "$DOMAIN" ] || { echo 'Specify --domain YOUR_REAL_DOMAIN' >&2; exit 2; }
command -v docker >/dev/null 2>&1 || { echo 'Install and start Docker Engine first.' >&2; exit 2; }
SOCKET=${DEVARD_DOCKER_SOCKET:-/var/run/docker.sock}
[ -S "$SOCKET" ] || { echo 'Local Docker socket unavailable.' >&2; exit 2; }
unset DOCKER_CONTEXT
export DOCKER_HOST="unix://$SOCKET"
[ "$(docker info --format '{{.OSType}}')" = linux ] || { echo 'Linux Docker Engine required.' >&2; exit 2; }
REF=${DEVARD_REF:-master}
case "$REF" in -*|'') echo 'Invalid DEVARD_REF' >&2; exit 2;; esac
# This is installation-time administrator authority, never an application mount.
exec docker run --rm --init \
  --mount "type=bind,src=$SOCKET,dst=/var/run/docker.sock" \
  --env "DEVARD_DOMAIN=$DOMAIN" --env "DEVARD_ADMIN_USERNAME=$ADMIN" --env "DEVARD_REF=$REF" \
  --env "DEVARD_VM_MEMORY=${DEVARD_VM_MEMORY:-16384}" --env "DEVARD_VM_CPUS=${DEVARD_VM_CPUS:-4}" \
  --entrypoint sh \
  docker@sha256:4e60c31615e83523afbb59773b25d055c0da9edcd5f80a4c6a6eebad49de1a25 \
  -ec 'apk add --no-cache git
       mkdir /source && cd /source
       git init -q
       git remote add origin https://github.com/devard-asoc/devard.git
       git fetch --depth=1 origin "$DEVARD_REF"
       git checkout -q --detach FETCH_HEAD
       test -f deploy/appliance/start || { echo "Selected source predates the portable appliance" >&2; exit 2; }
       git rev-parse HEAD
       exec sh ./devard appliance up --domain "$DEVARD_DOMAIN" --admin-username "$DEVARD_ADMIN_USERNAME"'
