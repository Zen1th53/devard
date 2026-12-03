# Deployment options

All options run the same Devard control plane and use the same API, roles, project
integrations, and scanner identities. Choose one installation method per state directory.

| Option | Host prerequisites | Start command | Intended use |
|---|---|---|---|
| [Complete starter](single-host.md) | Ubuntu 24.04, Docker, sudo | `sudo ./devard up --domain YOUR_REAL_DOMAIN` | Application plus first project and rootless Semgrep/Gitleaks/Syft/Grype runner |
| [Native launcher](native.md) | Linux, Docker/Compose, Python 3.12+, OpenSSL | `sudo ./devard deploy` | Existing supported single-host deployment |
| [Docker-only launcher](docker.md) | Native Linux Docker host; Docker only for tooling | `./devard up --control-plane-only --domain YOUR_REAL_DOMAIN` | Same Compose stack with configuration/tooling inside a short-lived container |
| [Kubernetes / Helm](kubernetes.md) | Cluster, Helm, kubectl, ingress, TLS, storage | `helm upgrade --install ... --wait --wait-for-jobs` | Dedicated single-node control-plane installation inside Kubernetes |

Download a release and prepare its private configuration before running these commands.
The Kubernetes chart is deliberately single-node: shared mutable integration files
and current persistence layout do not support an HA claim. It is not an automatic
conversion of scanners into Kubernetes Jobs.

## Included and separate components

Included: API, frontend, orchestration, source fetching, PostgreSQL, Temporal,
S3-compatible artifact storage, initialization/migrations, and metrics.
Existing GitLab is connected, never installed. Password login is the default;
SSO is optional. No local test credentials are shipped.

The complete starter prepares Semgrep/Gitleaks/Syft/Grype for the initial project. Other deployment
options and additional engines require prepared isolated runners and verified profiles.
Sonar requires SonarQube. CodeQL requires its CLI and language toolchains.
Neither Docker nor Kubernetes packaging removes these dependencies or third-party terms.
See [runner setup](../../infra/production/RUNNERS.md).

A Kubernetes-native scanner Job executor and fully automatic all-scanner provisioning
are not part of these deployment options. Do not grant the API a Docker socket or
cluster-admin access to simulate that functionality.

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
