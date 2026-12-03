# Single-host starter verification — 2026-12-03

Validated in a dedicated Ubuntu 24.04 ARM64 VM, separate from the existing Devard and
GitLab installations. The application data/volumes were initialized empty. Host package
installation, rootless Podman preflight, pinned engine preparation, migrations, first
project/identity provisioning and actual runner heartbeat were exercised.

The test hostname used a local trusted CA. Public DNS and ACME issuance were not tested;
production requires a real hostname and reachable ports 80/443. No TLS verification
bypass is part of the installer.

## Real API and scanner checks

- HTTPS session discovery, password authentication and logout passed.
- Source ZIP uploaded through the normal API under the generated administrator.
- Semgrep, Gitleaks, Syft and Grype ran as the unprivileged runner with network-disabled
  scan containers and enforced resource limits.
- A source tree with vulnerable lodash 4.17.20 completed all four jobs with full coverage;
  Security Gate returned FAIL.
- A clean source tree completed all four jobs with full coverage; Security Gate returned PASS.
- Gate policy and database freshness checks were not relaxed.
- Repeating `sudo ./devard up` succeeded with a new actual runner heartbeat; checksum
  checks confirmed unchanged initial credentials and installation/project/runner identities.

## Regression coverage

The automated suite checks private input staging under umask 0077, current Grype v6
schema metadata, pinned-profile installation, initial project scope, idempotent
registration, heartbeat requirements, and refusal to restore revoked identities.
Existing runner enrollment/revocation tests also passed.

## Limits

This is verification of the four-engine starter, not every Devard integration.
Trivy, OSV, Checkov, CodeQL, Sonar, DAST, GitLab CI and SSO were not revalidated by this
installation test. Other engines need their documented configuration. AMD64 manifests
are pinned but runtime testing here used ARM64. Multi-node API HA, public ACME, load
benchmarks and disaster recovery remain separate acceptance gates.
