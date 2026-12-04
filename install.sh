#!/bin/sh
# Online bootstrap for a clean dedicated host. Source comes only from Devard's repository.
set -eu
usage() {
  echo 'Usage: sudo sh install.sh --domain devard.your-company.tld'
  echo 'Clean Ubuntu 24.04 or Debian 13, systemd, amd64/arm64. Docker Engine must already be installed and running.'
  echo 'Set DEVARD_REF to a reviewed Git tag or full commit to pin the source (default: master).'
  echo 'Existing installation: sudo devard up. State: /var/lib/devard.'
}
case "${1:-}" in --help|-h) usage; exit 0;; esac
[ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ] || { usage >&2; exit 2; }
. /etc/os-release
case "$ID:${VERSION_ID:-}" in ubuntu:24.04|debian:13) ;; *) echo 'Use Ubuntu 24.04 or Debian 13; other host distributions require a supported VM.' >&2; exit 2;; esac
case "$(uname -m)" in x86_64|aarch64) ;; *) echo 'amd64 or arm64 required.' >&2; exit 2;; esac
[ -d /run/systemd/system ] && [ -f /sys/fs/cgroup/cgroup.controllers ] || { echo 'A booted systemd host with cgroup v2 is required.' >&2; exit 2; }
command -v docker >/dev/null 2>&1 || { echo 'Install and start Docker Engine first.' >&2; exit 2; }
unset DOCKER_CONTEXT
export DOCKER_HOST=unix:///var/run/docker.sock
docker info >/dev/null || { echo 'Start the local Docker Engine, then rerun this command.' >&2; exit 2; }
validate() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --domain|--admin-username|--config) [ "$#" -ge 2 ] && [ -n "$2" ] || { echo "Missing value: $1" >&2; return 2; }; shift 2;;
      *) echo "Unknown option: $1" >&2; return 2;;
    esac
  done
}
validate "$@"
[ "$#" -gt 0 ] || [ -f "${DEVARD_STATE:-/var/lib/devard}/runtime/runtime.json" ] || { usage >&2; exit 2; }
# flock is provided by util-linux on the supported base operating systems.
exec 8>/var/lock/devard-bootstrap.lock
flock -n 8 || { echo 'Another Devard bootstrap is running.' >&2; exit 2; }
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends ca-certificates git python3
install -d -m 755 /opt/devard /opt/devard/releases
TEMP=$(mktemp -d /opt/devard/.download.XXXXXXXX)
trap 'rm -rf "$TEMP"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
REF=${DEVARD_REF:-master}
case "$REF" in -*|'') echo 'Invalid DEVARD_REF' >&2; exit 2;; esac
# Never execute a partial HTTP download or merge remote code into a live checkout.
git -C "$TEMP" init -q
git -C "$TEMP" remote add origin https://github.com/devard-asoc/devard.git
git -C "$TEMP" fetch --depth=1 origin "$REF"
git -C "$TEMP" checkout -q --detach FETCH_HEAD
COMMIT=$(git -C "$TEMP" rev-parse HEAD)
DEST=/opt/devard/releases/$COMMIT
[ -f "$TEMP/deploy/single-host/host.py" ] || { echo 'Selected version predates clean-host installation. Select a newer DEVARD_REF.' >&2; exit 2; }
# Preserve a prior checkout instead of overwriting any operator modifications.
if [ -e "$DEST" ]; then
  [ -d "$DEST/.git" ] && [ "$(git -C "$DEST" rev-parse HEAD)" = "$COMMIT" ] && [ -z "$(git -C "$DEST" status --porcelain --untracked-files=all)" ] || {
    echo "Existing source directory has changes: $DEST. Preserve it and resolve manually." >&2; exit 2;
  }
else
  mv "$TEMP" "$DEST"
fi
printf 'Installing Devard commit %s. Retry from %s with sudo ./devard up.\n' "$COMMIT" "$DEST"
sh "$DEST/devard" up "$@"
# Switch the operations shortcut only after installation and runner checks succeeded.
ln -sfn "$DEST" /opt/devard/current.new
mv -Tf /opt/devard/current.new /opt/devard/current
if [ -e /usr/local/bin/devard ] && ! grep -q '# Devard managed launcher' /usr/local/bin/devard; then
  echo 'Existing /usr/local/bin/devard left unchanged. Use /opt/devard/current/devard.'
else
  cat > /usr/local/bin/devard <<'EOF'
#!/bin/sh
# Devard managed launcher
exec /opt/devard/current/devard "$@"
EOF
  chmod 755 /usr/local/bin/devard
fi
