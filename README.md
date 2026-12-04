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

## Deployment options

The default is a [portable Linux + Docker appliance](docs/deployment/portable.md).
It runs the full starter in a Linux VM inside an **unprivileged container**. No host
Python, Podman, package manager or systemd is required. A native full-stack install,
control-plane-only Compose and Kubernetes/Helm remain available as explicit alternatives.

## Quick start

With a Linux Docker Engine (amd64/arm64), extract the source release and run:

```sh
./devard up --domain security.your-company.tld
```

The [portable guide](docs/deployment/portable.md) also includes **one Docker command**
that downloads and installs the source without manual cloning/extraction.
Use a real DNS hostname pointing at the server and allow inbound 80/443. Internet
access, at least 20 GB RAM and 120 GB free disk are needed for the default full stack.

The command builds the appliance, boots its persistent guest, prepares Devard, the
password administrator, the first project and all starter engines, and waits for
readiness. GitLab is not installed; SSO is optional. DAST targets still need approval
and application-specific builds remain project configuration.

**Performance:** software emulation works without KVM but can be slow. On a KVM-capable
host, use `DEVARD_ACCEL=kvm ./devard up --domain ...` from the extracted release.
For native performance on Ubuntu 24.04 / Debian 13, use `sudo ./devard up --native --domain ...`.
The appliance never receives the host Docker socket or privileged mode. Its data live
in the `devard-appliance-data` volume; do not delete that volume during upgrades.

Read credentials explicitly:

```sh
docker exec devard-appliance python deploy/appliance/entry.py credentials
```

[Installation and operations](docs/deployment/portable.md) ·
[Native host installation](docs/deployment/single-host.md) ·
[Other deployment options](docs/deployment/README.md) ·
[Adding nodes](docs/deployment/scaling.md)

## Documentation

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
