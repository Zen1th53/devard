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

Choose the [native, Docker-only, or Kubernetes/Helm guide](docs/deployment/README.md).
The Linux starter includes the first static runner; other methods install the control plane.
The Helm chart currently targets one node and does not provide HA or a native scanner Job executor.

## Quick start

For a clean server without Docker, Git or Python, use the [one-command online installer](docs/deployment/clean-linux.md).

On Ubuntu Server 24.04 or Debian 13, extract the release and run (Docker is installed automatically):

    sudo ./devard up --domain security.your-company.tld

Use a real DNS name pointing at the server and allow inbound 80/443. The installer
prepares the application, generated password administrator, first project and
rootless scanner workers. It installs the required host packages automatically.
Internet access is required; this is not an offline bundle.

Repeat `sudo ./devard up` using the same state directory to update. Existing data and
keys are preserved. For optional SSO, use a private config.json instead of --domain.

[Complete installation and first scan](docs/deployment/single-host.md) ·
[Adding nodes and distributing work](docs/deployment/scaling.md)

For a control-plane-only installation on another native Linux Docker host:

    ./devard up --control-plane-only --domain security.your-company.tld

Download and checksum-verify the [release](https://github.com/devard-asoc/devard/releases)
before installation. Other scanners, DAST environments, GitLab and SSO still need their
specific configuration; the starter includes all scanner engines; targets, repositories and application builds still need project configuration.

Initial credentials are available only on the server:

    sudo cat /var/lib/devard/initial-access.txt

Username/password login is the default; SSO is optional. GitLab is not installed.
The default command prepares all starter engines; [additional project runners](infra/production/RUNNERS.md)
require enrollment. See [DEPLOYMENT.txt](DEPLOYMENT.txt) for the complete procedure.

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
