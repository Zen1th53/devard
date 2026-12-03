# Complete single-host starter installation

The default `up` command prepares a usable starting point on one server: the Devard
control plane, password login, a real organization/project and an admitted rootless
runner for Semgrep SAST, Gitleaks secret scanning and Syft/Grype dependency analysis. It does not ship test credentials.
GitLab is connected later; a new GitLab server is never installed.

## Requirements

- A dedicated Ubuntu Server 24.04 host, systemd, Linux amd64 or arm64.
- Docker Engine installed and running. The installer uses its local Unix socket.
- Root access to provision an unprivileged `devard-runner` account, subordinate IDs,
  packages, user services and persistent directories.
- A real DNS hostname pointing to the server; inbound TCP 80/443 and outbound access
  to Ubuntu, Python and container registries. Public certificate issuance must work.
- Suggested starting capacity: 4 CPU, 16 GB RAM, 100 GB SSD. Measure actual workloads;
  this is a starting size, not a throughput guarantee.

Download and checksum-verify the source release, extract it, enter its directory,
then replace this hostname and run:

```sh
sudo ./devard up --domain security.your-company.tld
```

No manually written configuration or registration token is needed for the initial
project. The command installs Python/Podman dependencies on the host, generates
secrets, prepares immutable scanner images, starts Docker services, registers the
project-scoped runner and waits for its actual heartbeat. Any failed stage exits
nonzero. Read the error; a printed web URL alone is not evidence of a successful scan.

## First use

1. Read `sudo cat /var/lib/devard/initial-access.txt` in your private terminal.
2. Open your HTTPS domain and sign in. Change the generated password in your profile.
3. Open **My first project → Scanning**, select ZIP and upload your source archive.
4. Select Semgrep, Gitleaks, Syft and Grype. Start the scan and inspect both job outcomes and Findings.
5. Add your real users and project roles. Connect your existing GitLab if required.

The starter runner serves only this project. Additional projects require their own
runner enrollment/admission. The installer does not silently give one identity access
to all existing or future projects. Renaming the initial project does not break it.
Revoking or pausing the runner is respected; rerunning installation does not restore it.

## What is and is not prepared

| Component | Initial installation |
|---|---|
| UI/API, PostgreSQL, Temporal, object store, orchestrator, fetcher | Installed |
| Password administrator, organization, first project | Created once |
| Semgrep + Gitleaks + Syft + Grype, pinned images, rules and database | Prepared and assigned to the first project |
| Other supported SAST/SCA engines | Remain available; require matching engine profiles and dependencies |
| CodeQL / Sonar | Require CLI/language toolchains or SonarQube and their worker configuration |
| DAST | Requires a target, approved scope, appropriate network access and configured DAST runner |
| SSO / GitLab | Optional integrations; configure for your organization |

This is not an all-scanners-preconfigured appliance. Existing scanner capabilities
are not removed. A successful starter scan is not proof that every engine or CI policy
is ready. Follow [RUNNERS.md](../../infra/production/RUNNERS.md) for additional engines.

## Operations

Repeat `sudo ./devard up` from the same release/source directory for an idempotent
installation. Preserve `/var/lib/devard` and `/var/lib/devard-runner`.
For a custom state path, use `sudo env DEVARD_STATE=/srv/devard ./devard up ...`
on every invocation. Keep the default starter account/home; only one starter
installation per host is supported.

The worker runs as a systemd **user** service. Inspect it as follows:

```sh
uid=$(id -u devard-runner)
sudo -u devard-runner env XDG_RUNTIME_DIR=/run/user/$uid \
  DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$uid/bus \
  systemctl --user status devard-starter.service
sudo journalctl _UID=$uid --since '15 minutes ago'
sudo sh deploy/docker/devard-docker status
sudo sh deploy/docker/devard-docker logs
```

Control-plane-only installation remains available for other native Linux Docker hosts:

```sh
./devard up --control-plane-only --domain security.your-company.tld
```

That path does not install a runner. Helm also remains a control-plane deployment.

## Upgrade and recovery

Use a maintenance window: pause new submissions and let active scans finish first.
The starter worker is stopped while its source is updated.
Back up both application state and runner identity before upgrading. Preserve CA keys,
artifacts, PostgreSQL/Temporal data and secrets together; rehearse restoration to an
isolated host. Never put these directories in Git or a release archive.

A failed preparation does not authorize disabling rootless/cgroup/seccomp checks.
Fix the host prerequisites and retry. A partial control-plane initialization or a
revoked starter identity requires explicit operator recovery rather than key rotation.
For a customized existing deployment, use `--control-plane-only`: the starter installer
refuses to replace separately managed scanner profiles.

See [scaling and multiple nodes](scaling.md) before adding capacity.

## Vulnerability database freshness

The installer downloads and verifies a Grype database snapshot before enabling its
profile. An existing valid snapshot less than 24 hours old may be reused without modification. Scan jobs use this pinned snapshot without live network updates. Refresh it
in a maintenance window by rerunning `sudo ./devard up`: this also refreshes the matching
server/worker profiles. The Gate rejects stale databases (the default limit is 72 hours),
so schedule refreshes before that limit. Never disable freshness checks to obtain PASS.
Old database snapshots are retained for historical jobs; monitor disk usage and remove
only snapshots no longer referenced by retained executions.

See [the tested installation scope](STARTER-VERIFICATION.md) for actual checks and limitations.
