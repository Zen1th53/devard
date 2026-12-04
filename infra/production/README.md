# Devard deployment bundle

The existing native lifecycle is documented below. An [optional VM appliance](../../docs/deployment/portable.md) is also available for Linux Docker hosts without host package preparation.
The advanced native lifecycle described below assumes Docker Engine and Docker Compose v2+.
This is a single-host production candidate, not an HA cluster or a production certification.
Persistent state is stored separately from source code.

Start with [DEPLOYMENT.txt](../../DEPLOYMENT.txt), then use the
[operator guide](OPERATOR.md) and [verification notes](VERIFICATION.md).

## First installation

Requirements: Docker Engine, Compose, Buildx, Python 3.12+, OpenSSL, a DNS name
pointing at the host, and ports 80/443. Suggested starting capacity: 4 CPU,
8–16 GB RAM, and at least 100 GB SSD. Actual capacity depends on workload.
Scanner runner resources are separate.

1. Verify SHA256, extract the release, and run
   `python3 -m infra.production.verify_release` inside it. Obtain the checksum
   through a trusted channel; bundles do not carry a publisher signature.
2. Copy `infra/production/config.example.json` to `config.json`; run
   `chmod 600 config.json`. Set the domain and initial administrator username.
   Default authentication is `auth_mode: local`.
3. The generated password is stored in `/var/lib/devard/initial-access.txt`
   (root-owned, mode 0600). Alternatively, set a 16–256-character `admin_password`
   in the private configuration. Bootstrap receives a hash rather than plaintext.
4. Run `sudo ./devard deploy`, sign in over HTTPS, and change the password in your profile.

Deploy builds locked dependencies, starts persistent stores, applies Temporal/Django
schemas, creates the bucket and namespace, bootstraps the administrator, and starts
control-plane services. Only Caddy publishes ports 80/443. Registry, Python/npm,
and ACME connectivity are required. This is a source bundle, not offline images.

## Optional SSO

For a new installation, set `oidc_issuer`, `oidc_client_id`, and `oidc_client_secret`.
HTTPS discovery and issuer matching are checked. Retain `auth_mode: local` to keep
password login available alongside SSO. Callback:
`https://YOUR-DOMAIN/api/v1/auth/oidc/callback`.

`admin_subject` is optional in local mode and, when supplied, binds the administrator
to an exact OIDC subject. Explicit SSO-only mode `auth_mode: oidc` requires a subject.
The bundle installs neither an identity provider nor GitLab. Full SSO configuration
through the UI is not implemented.

Repeated deploy does not reset the administrator password or change authentication
mode. Do not delete runtime.json to change authentication: this would attempt to
create new keys. Update existing runtime configuration explicitly and retain a
prepared local administrator account.

## Services and boundaries

- Caddy, compiled frontend, HTTPS, and security headers.
- Django ASGI API without a Docker/Podman socket.
- Separate orchestrator, source fetcher, and metrics collector.
- PostgreSQL 16 with separate Devard/Temporal databases and roles, using verified TLS.
- Persistent SQL-backed Temporal Server and a separate schema job, not a dev server.
- SeaweedFS S3 with credentials and an internal HTTPS proxy.
- Persistent volumes, healthchecks, resource limits, and bounded Docker logs.

An internal CA is generated on the server. PostgreSQL/S3 certificates last one year:
monitor expiry and renew while preserving the CA. Caddy renews public certificates
when ACME remains available. Temporal stays in a private Docker network without
published ports; multi-host deployments require separately designed networking/mTLS.
Do not expose internal ports manually.

## Scanners and integrations

A working control plane neither authorizes arbitrary network scans nor connects all
repositories. Create projects, role assignments, GitLab bindings, pinned scanner profiles,
and registered runners. New installations contain no test credentials or projects.

SAST/SCA/Secrets execution requires **rootless Podman, Linux cgroup v2, and seccomp**.
Do not replace this boundary with a privileged container sharing the API host's Docker
socket. Adapter and CI/CD integration code is included. See [RUNNERS.md](RUNNERS.md).

CodeQL remains enabled by the `all-private` policy; install its CLI/toolchains and
build profiles on its isolated executor. Sonar requires SonarQube and project credentials.
DAST requires approved scope and prepared network access. Existing access checks remain enforced.

## Operations

    sudo ./devard native status
    sudo ./devard native logs
    sudo ./devard check
    sudo ./devard backup
    sudo ./devard native stop

Stopping does not delete data. There is no volume-deletion command.
Runtime and integration configuration live under `/var/lib/devard`; back them up to
protected storage, separately from release archives. Runtime JSON contains secrets.
Do not publish `docker compose config` output.

Backup captures a consistent Devard database snapshot and database-referenced S3
objects. It does not replace separate Temporal PostgreSQL, internal CA, and secret backups.
Encrypt off-host copies and test isolated restore/quarantine. Extended recovery
procedures are in `docs/runbooks/operations.md` (historical Russian notes).

Metrics are stored in a private volume. Connect a protected Prometheus collector and
Alertmanager; rules are in `infra/ops/monitoring/alerts.yml`. External on-call delivery
requires your monitoring stack and recipient configuration.

## Upgrades and rollback

Extract a new bundle into a new directory. Check the checksum and migration changes;
back up and validate on staging first. Reuse `/var/lib/devard` and **do not run configure again**.
From the new directory, run `sudo ./devard deploy`.

Rolling back code requires schema compatibility. Destructive migrations are not
automatically reversed; use isolated database restore/quarantine. Single-host deployment
does not provide zero-downtime or HA. Schedule a maintenance window.

Images are pinned by digest in `images.lock.json`; dependencies use lock files and
hashed requirements. Control-plane services do not mount a Docker socket. The API uses
a non-root user and read-only root filesystem, with writable tmpfs/integration paths.
Host root and Docker daemon owners can access containers and volumes: restrict these
privileges and keep untrusted workloads away from this host.

## References

- https://docs.docker.com/compose/how-tos/production/
- https://docs.docker.com/compose/how-tos/use-secrets/
- https://docs.temporal.io/self-hosted-guide
