# Deployment options

All options run the same Devard control plane and use the same API, roles, project
integrations, and scanner identities. Choose one installation method per state directory.

| Option | Host prerequisites | Start command | Intended use |
|---|---|---|---|
| [Portable full-stack appliance](portable.md) | Linux Docker Engine, amd64/arm64; 20 GB RAM | `./devard appliance up --domain YOUR_REAL_DOMAIN` | Guest VM with all starter scanners; no host packages |
| [Native complete starter](single-host.md) | Ubuntu 24.04 / Debian 13, systemd, sudo, Docker Engine running | `sudo ./devard up --domain YOUR_REAL_DOMAIN` | Application plus first project and rootless scanner workers |
| [Native launcher](native.md) | Linux, Docker/Compose, Python 3.12+, OpenSSL | `sudo ./devard deploy` | Existing supported single-host deployment |
| [Docker-only launcher](docker.md) | Native Linux Docker host; Docker only for tooling | `./devard up --control-plane-only --domain YOUR_REAL_DOMAIN` | Same Compose stack with configuration/tooling inside a short-lived container |
| [Kubernetes / Helm](kubernetes.md) | Cluster, Helm, kubectl, ingress, TLS, storage | `helm upgrade --install ... --wait --wait-for-jobs` | Dedicated single-node control-plane installation inside Kubernetes |

The original native `up` and lifecycle commands retain their behavior. The VM appliance is opt-in and does not replace native, Docker-only or Helm deployment.

For a clean machine, compare the [installation methods](clean-linux.md). The starter needs only a hostname; the advanced methods use their documented configuration.
The Kubernetes chart is deliberately single-node: shared mutable integration files
and current persistence layout do not support an HA claim. It is not an automatic
conversion of scanners into Kubernetes Jobs.

## Included and separate components

Included: API, frontend, orchestration, source fetching, PostgreSQL, Temporal,
S3-compatible artifact storage, initialization/migrations, and metrics.
Existing GitLab is connected, never installed. Password login is the default;
SSO is optional. No local test credentials are shipped.

The complete starter prepares the scanner stack for the initial project. Other deployment
options require prepared isolated runners and verified profiles. The starter installs
SonarQube and the Linux CodeQL CLI/toolchains; application builds and target approvals
remain project-specific.
Neither Docker nor Kubernetes packaging removes these dependencies or third-party terms.
See [runner setup](../../infra/production/RUNNERS.md).

A Kubernetes-native scanner Job executor and fully automatic all-scanner provisioning
are not part of these deployment options. Do not grant the API a Docker socket or
cluster-admin access to simulate that functionality.

See [backup and isolated recovery](recovery.md) for the separate recovery database profile.

## Shared acceptance checklist

1. Verify the downloaded archive and manifests before installation.
2. Confirm HTTPS and change the bootstrap administrator password.
3. Create separate users and project roles; verify Viewer and cross-project denial.
4. Register and admit project runners; verify a real scan, not just API health.
5. Connect GitLab, import an exact SHA, and validate both passing and failing Gate results.
6. Request and independently approve a DAST target; verify scope restrictions and authentication.
7. Take an off-host backup and test isolated restoration.
8. Review [verification limits](../../infra/production/VERIFICATION.md).

See [capacity and additional nodes](scaling.md) for supported runner scaling and the
current limits of multi-node API deployments.

### Full Docker execution without a VM

An additional [full Docker deployment candidate](containers.md) starts the control plane
and dedicated scanner workers with `./devard docker up --domain YOUR_DOMAIN`.
Previous methods and their commands are unchanged. See its validation status and
host requirements before installing.
