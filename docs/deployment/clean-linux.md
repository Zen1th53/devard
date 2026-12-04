# Install on a clean Linux server

Install and start Docker Engine first. The full starter then installs the remaining
host dependencies automatically. You do not need Git, Python, host Compose, a cloned repository, a downloaded release,
or a hand-written configuration file beforehand. Git and Python are installed by
the bootstrap; Compose and Buildx run inside the existing deployment-tool container.

## Host contract

Use a dedicated **Ubuntu Server 24.04 or Debian 13** host, **amd64 or arm64**,
with systemd, cgroup v2 and a running local Docker Engine. Root/sudo access, Internet access to package repositories,
GitHub and container registries, a real DNS hostname pointing to the server, and
inbound TCP 80/443 are required. Start with at least 4 CPUs, 16 GB RAM and 100 GB SSD;
large language builds and simultaneous scans need more. Initial installation downloads
scanner engines, language toolchains and vulnerability databases and can take a long time.

“Any Linux” is not an accurate compatibility promise. Alpine/OpenRC, older distribution
packages, unsupported CPU architectures, restricted containers and SELinux-enforcing
hosts are not covered by this starter. Use a supported VM on those hosts. The installer
refuses incompatible systems instead of disabling SELinux or weakening scanner isolation.
Ubuntu ARM host preparation has been exercised on a fresh VM; see verification below.
Debian 13 has a package plan and automated regression coverage, but needs full VM acceptance.

## One command after Docker installation

Replace `security.your-company.tld` with your hostname. This is one shell command;
line breaks are only for readability. It installs the download tool even when `curl`
is absent, downloads the complete bootstrap before executing it, and cleans up the
private temporary file on success or failure.

```sh
sudo sh -c '
  set -eu
  apt-get update
  apt-get install -y --no-install-recommends ca-certificates curl
  script=$(mktemp)
  trap '\''rm -f "$script"'\'' EXIT
  curl --fail --show-error --silent --location --proto "=https" --tlsv1.2 \
    https://raw.githubusercontent.com/devard-asoc/devard/master/install.sh -o "$script"
  sh "$script" --domain security.your-company.tld
'
```

The URL requires a published revision containing `install.sh`. An unpublished local
change does not update GitHub. For a release extracted locally, the equivalent is:

```sh
sudo ./devard up --domain security.your-company.tld
```

The command refuses to proceed if the local Docker daemon is unavailable. It does not
install, upgrade, restart or reconfigure Docker. Python, rootless Podman, scanner
profiles and worker registration are prepared automatically after that check.

The bootstrap fetches the official GitHub repository over HTTPS and prints the exact
commit. It installs that checkout in `/opt/devard/releases/COMMIT`. To pin reviewed
source, replace `master` in the download URL with a full commit and set the same
`DEVARD_REF=FULL_COMMIT` before `sh "$script" ...`. The default follows master; this
is online source installation, not a signed offline image bundle. For a checksum-
verified release workflow, use [DEPLOYMENT.txt](../../DEPLOYMENT.txt).

## Result and first use

The installer prepares the API/UI, PostgreSQL, Temporal, object storage, orchestration,
a password administrator, the first project, and project-scoped rootless workers.
Semgrep, Gitleaks, Syft, Grype, Trivy, OSV, Checkov, CodeQL, SonarQube/SonarScanner,
ZAP, Nuclei and Nikto remain included. It waits for worker heartbeats before reporting
success. GitLab is not installed; SSO is optional.

1. Read `sudo cat /var/lib/devard/initial-access.txt` on the server.
2. Open your HTTPS domain and sign in. Change the generated password.
3. Open **My first project → Scanning** and upload a source ZIP or connect GitLab.
4. For DAST, request and approve a target and verify connectivity before scanning.

The worker identity belongs to the initial project. Other projects need their own
runner enrollment/admission. Application-specific build commands, GitLab credentials,
DAST target scope and authorization cannot be inferred by an installer.

## Retry, maintenance and updates

After successful bootstrap, `/usr/local/bin/devard` points to the installed source.
Use `sudo devard up` to retry/refresh the same version. Existing credentials, volumes
and state are retained; revoked runner identities are not silently re-enabled.
If installation failed before the shortcut was created, enter the source directory
printed by the bootstrap and run `sudo ./devard up` with the original arguments.
Rerun the bootstrap to fetch a newer source revision during a maintenance window,
after backup and draining active scans. Modified source directories are never overwritten.

For custom state, set `DEVARD_STATE` consistently on **every** bootstrap and lifecycle
invocation. Preserve `/var/lib/devard`, `/var/lib/devard-runner`, and any custom state.
Do not remove old source directories until recovery and rollback needs are understood.

See [single-host operations](single-host.md), [backup/restore](../../infra/production/README.md)
and [scaling to additional nodes](scaling.md).

## Verification scope

Shell parsing and package/preflight regression tests cover unsupported hosts, cgroups,
SELinux refusal, existing Docker preservation, refusal without Docker, failed package installation and ignoring
remote Docker contexts. A fresh Ubuntu 24.04 ARM VM is used to exercise package installation
and local Docker readiness. This does not establish end-to-end production readiness on
all distributions or validate every scanner/language combination.
