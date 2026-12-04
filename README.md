<p align="center"><img src="apps/web/public/brand/devard-logo.svg" width="120" alt="Devard"></p>
<h1 align="center">Devard</h1>
<p align="center"><strong>Application security in one workspace</strong></p>
<p align="center">Application Security Orchestration & Correlation · Release Candidate</p>
<p align="center"><a href="DEPLOYMENT.txt">Deployment</a> · <a href="infra/production/OPERATOR.md">User guide</a> · <a href="https://github.com/devard-asoc/devard/releases">Download</a></p>

Devard brings source code, dependency, secret, and running application analysis together.
Teams connect projects, run security checks, triage findings, and evaluate a Security Gate
for software delivery.

## Capabilities

| Area | Capabilities |
|---|---|
| Projects and access | Organizations, groups, project roles, system administration, and audit |
| SAST | Semgrep, CodeQL, SonarScanner |
| SCA / Secrets / IaC | Syft, Grype, Trivy, OSV-Scanner, Gitleaks, Checkov |
| DAST | OWASP ZAP, Nuclei, Nikto; approved targets, network boundaries, and rate limits |
| Application authentication | Bearer, Cookie, forms, OIDC, and API workflows |
| Findings | Unified inventory, source context, evidence, triage, and history |
| GitLab / CI/CD | Exact-SHA imports, pipeline checks, Security Gate, merge and release integrations |
| Runners | Project runner registration, admission, job queues, and diagnostics |

Scanner availability depends on the installed runtime, profiles, and supported language/build.
SonarScanner requires SonarQube. GitLab features depend on the server edition and configuration.

## How it works

**Project → source snapshot or approved target → runners → scanners → Findings → Security Gate**

1. An administrator creates the workspace, users, and role assignments.
2. The team connects GitLab and project runners.
3. Developers run static analysis and inspect findings.
4. For DAST, the requester describes the target, authentication, scanners, and API workflow.
5. A Security Approver approves network and API boundaries. A runner checks connectivity.
6. The team runs checks, triages risks, and evaluates the gate.

Connecting GitLab does not automatically block direct merges or releases.
GitLab-side enforcement must be configured and verified separately.

## Architecture

![Devard system architecture](docs/architecture/devard-system-architecture.svg)

The control plane manages project permissions, immutable scan context and delivery decisions.
Project-scoped workers execute isolated scanners; GitLab CI and optional SSO are external integrations.
See the [architecture guide](docs/architecture/README.md) or download the
[interactive offline HTML](docs/architecture/Devard_System_Architecture.html) for component details,
scan flows, roles and deployment boundaries.

## Deployment options

All existing methods remain available. Choose from the [deployment guide](docs/deployment/README.md):

| Method | Command | Scope |
|---|---|---|
| Native full stack (existing default) | `sudo ./devard up --domain DOMAIN` | Ubuntu 24.04 / Debian 13 + Docker; all starter engines |
| Docker-only Compose | `./devard up --control-plane-only --domain DOMAIN` | Control plane; isolated workers configured separately |
| Kubernetes / Helm | See [Helm guide](docs/deployment/kubernetes.md) | Control plane; current single-node constraints apply |
| Optional VM appliance in Docker | `./devard appliance up --domain DOMAIN` | Full starter in an unprivileged guest VM; no host packages |

The appliance is an **additional method**, not a replacement for native/Compose/Helm.
It needs Linux Docker Engine (amd64/arm64), about 20 GB RAM, 120 GB free disk,
Internet access and a real DNS hostname with inbound 80/443. Software emulation is
slower than native execution; KVM is optional. Guest lifecycle was tested, but full
all-scanner acceptance in this packaging is not yet complete.

## Quick start

With Docker running on Ubuntu 24.04 / Debian 13, extract the release and run:

```sh
sudo ./devard up --domain security.your-company.tld
```

Read credentials with `sudo cat /var/lib/devard/initial-access.txt`.
Password login is the default; SSO is optional and GitLab is not installed.

For the optional VM appliance, use the [separate installation guide](docs/deployment/portable.md),
including a single Docker command for downloading and installing it. Its data use
`devard-appliance-data`; native host state is not migrated or replaced automatically.
Both methods publish ports 80/443 and must not be started on those same ports together.

[Native installation](docs/deployment/single-host.md) ·
[Optional appliance](docs/deployment/portable.md) ·
[Adding nodes](docs/deployment/scaling.md)

## Documentation

- [System architecture — diagram, flows and roles](docs/architecture/README.md)

- [Deployment and upgrades](infra/production/README.md)
- [User and administrator guide, including workflows](infra/production/OPERATOR.md)
- [Runner setup](infra/production/RUNNERS.md)
- [Verification and limitations](infra/production/VERIFICATION.md)
- [Contributing](CONTRIBUTING.md) · [Security reporting](SECURITY.md)

Historical engineering notes and acceptance logs under docs/ retain their original language.
The application UI currently contains Russian labels; translating this documentation does not
change the application language.

## Status

**Release Candidate. Full production readiness has not been established.**

Real static scanners, GitLab CI, Sonar, Devard SSO, DAST, and HTTPS Form/Bearer/Cookie
workflows were exercised on a separate archive installation.
[Verification notes](infra/production/VERIFICATION.md) distinguish tested behavior from limitations.

Remaining checks include target-application DAST OIDC, direct-release enforcement,
failure recovery, and sustained load. Partial Nuclei/Nikto coverage is not treated as a clean result.
Implementation or automated tests do not establish acceptance of every integration or language.

## Licensing

An open-source license for Devard's own code has not yet been selected.
A public repository does not by itself grant a permissive license.
Third-party components retain their own terms: [THIRD_PARTY.md](THIRD_PARTY.md).

### Full Docker execution without a VM

An additional [full Docker deployment candidate](docs/deployment/containers.md) starts the control plane
and dedicated scanner workers with `./devard docker up --domain YOUR_DOMAIN`.
Previous methods and their commands are unchanged. See its validation status and
host requirements before installing.
