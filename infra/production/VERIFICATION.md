# Verification status

## Integration and architecture follow-up — December 4, 2026

The same isolated full-Docker installation was checked against a real local GitLab
and a separate real Keycloak realm. No mock GitLab responses or test UI screens were
used. Test DNS and locally trusted TLS certificates were used; public ACME remains
outside this evidence.

| Check | Result / evidence |
|---|---|
| Real GitLab push / vulnerable source | Pipeline **95** failed; Devard Gate **fail**, bound to SHA `ea9be8ac014dbc9f9654981d022a978661be7bc9` |
| Real GitLab push / clean source | Pipeline **97** succeeded; Gate **pass**, bound to SHA `4d27ecfd6700c73ab0829e98aed374b4bf781667` |
| Devard SSO / real Keycloak | Unknown subject denied; provisioned subject logged in with no project access; explicit Viewer assignment exposed one project; admin API denied |
| Local login alongside SSO | Password login remained available with optional SSO enabled |
| Authenticated DAST / real HTTPS target | Independent approval, API challenge/login, token extraction and identity verification, then five-step create/read/update/delete/verify workflow completed |
| Negative DAST authentication | Wrong password produced `auth_workflow_failed`; wrong identity produced `auth_identity_mismatch` |
| Negative API extraction | Missing response field produced `workflow_partial`; subsequent normal steps skipped and the approved cleanup step still ran |
| Consistent backup + isolated restore | **85 tables, 62 objects, 5 Gate replays** verified against a separate TLS PostgreSQL container and isolated S3 bucket; source DB grants unchanged |
| Abrupt process failure | Host-side SIGKILL of API and PostgreSQL container processes recovered automatically in **2.42 s** and **1.04 s** respectively; existing session, project IDs and completed runs remained readable |
| Parallel read smoke | **300 authenticated requests**, concurrency **5**, zero failures; median **22.2 ms**, p95 **43.9 ms** on this test host |
| Regression suite after recovery change | **887 passed, one skipped**; skip still requires the optional external CodeQL test bundle |
| Release packaging checks | **33 passed** after including architecture documentation in the release allowlist |
| Architecture document | Offline SVG/HTML; labels fit, component details, keyboard, search, theme and mobile containment passed browser checks |

An initial CI run (pipeline 94) correctly returned **error** for incomplete OSV
coverage of an empty requirements file, despite finding vulnerable dependencies.
The explicit npm-only fixtures then passed the expected fail/pass assertions.
A subsequent job could not pull its image because the registry TLS handshake timed
out. The acceptance runner was pinned to the already downloaded image digest with
`if-not-present`; no TLS validation or scanner policy was weakened.

The recovery drill exposed that the application role cannot create databases, as
intended by production permissions. The tool now accepts a protected
`--target-db-env` profile for an operator-owned recovery database, with mandatory
`verify-full` TLS. The real drill used this path successfully. See
[recovery instructions](../../docs/deployment/recovery.md). This was a separate
container on the same physical host, not an off-host disaster-recovery exercise.

Still not established: public DNS/ACME on the destination server, the complete
historical browser matrix, target-application OIDC login (distinct from Devard SSO),
positive merge-train/merged-result behavior on an appropriately licensed GitLab,
direct release-bypass enforcement, all scanner language/build combinations,
production-scale sustained workload, multi-node failover and off-host restoration
including Temporal, secrets and Sonar. Nikto's earlier partial coverage is unchanged.
The process-failure test used host-side signals, not Docker's intentional stop operation; it does not simulate host power loss or storage failure.
These limits prevent a blanket claim that everything is production-confirmed.

The architecture is published as [HTML, SVG and a source map](../../docs/architecture/README.md).
It distinguishes implemented components from acceptance evidence and deployment limits.

## Full Docker acceptance follow-up — December 4, 2026

This run used a separate Ubuntu 24.04 ARM64 Linux host with Docker Engine 29.1.3,
cgroup v2, 6 vCPU, 20 GiB RAM and a 120 GiB disk. Devard ran as ordinary sibling
containers; no guest VM ran inside the deployment. The Linux test host itself was
a Lima VM on a Mac. The existing native development database was not reused.

Confirmed:

- The launcher completed installation and enrolled static, DAST and Sonar workers.
  An update reused the same state and preserved prior scan history. A subsequent
  managed stop left no running containers on the dedicated engine. Resume retained
  the original login credentials, both completed eight-engine runs, all 16 jobs and
  the original OSV exit code, verified through HTTPS. This is graceful lifecycle
  acceptance, not a crash-recovery or backup-restore test.
- HTTPS password login, invalid-password rejection, profile, administration,
  groups, projects, logout and mobile layout passed browser checks, with no page
  JavaScript errors. A separate HTTP client verified the fixture certificate.
- 136 live HTTP checks passed across seven project roles and two test projects:
  project isolation, forbidden administration, enrollment/admission, target
  request rejection, stale decisions, Hold, upload permissions, disabled accounts,
  audit and password changes.
- All eight static engines ran through the installed HTTPS API and registered
  worker: Semgrep, Gitleaks, Syft, Grype, Trivy, OSV, Checkov and CodeQL. The
  vulnerable run `5e871976-22fc-4675-b9f1-d1c2709ecaa8` had complete coverage from
  every engine and failed Gate as expected. Clean run
  `a0ef6776-071e-4e57-bbac-c2fdf26c45fb` also completed all eight engines and passed
  Gate, including the explicit zero-package OSV case.
- A separate real CodeQL extraction/query run found `py/flask-debug`.
- SonarScanner submitted a real analysis to the installed SonarQube. The compute
  task succeeded and the returned revision matched the submitted revision.
- Real ZAP and Nuclei Baseline runs against an owned isolated HTTP target completed
  with four findings each. These engine checks are separate from approval/API
  integration acceptance.
- Nikto finished its engine pass with 32 findings, 8,871 forwarded requests and
  110 blocked requests (100 scope violations, four closed connections and six
  invalid requests). Coverage remained `partial` / `active_partial`; it is not
  recorded as a full successful scan.
- Final regression suite: **879 passed, one skipped**. The skip requires a
  separately supplied CodeQL integration bundle; the real CodeQL execution above
  was performed independently. Web build and six web unit tests passed. Ruff
  and diff whitespace checks passed. The build retains a bundle-size warning.

The run found and fixed a parallel shared-image exporter race, Semgrep report
collection from container tmpfs, Helm control-image substitution after the build
change, and OSV's explicit empty-lockfile result. OSV exit 128 is accepted only
with complete per-file zero-package evidence, no contradictory diagnostics and
an empty report; its original exit code is retained. Missing evidence still fails.

Limits: HTTPS used a local test CA and fixture-only DNS/trust configuration; public
ACME was not exercised. The pinned amd64 SonarScanner used host binfmt on ARM64.
GitLab CI, SSO, authenticated/API-scenario DAST, the complete historical browser
matrix, multi-node operation, sustained load, off-host restore, power-loss recovery
and an amd64/distribution/kernel matrix are not established by this run. Earlier
native/archive integration results below are separate evidence. This remains a
deployment candidate, not production certification or support for every Linux host.

## Deployment-method compatibility — December 4, 2026

The appliance is published as an additional method, selected with `./devard appliance up`.
The existing `up`, `status`, `logs` and `stop` commands retain native behavior;
Docker-only Compose and Helm remain available. 47 targeted tests passed, including
nine launcher routing cases. This compatibility update did not rerun full deployment
or scanner acceptance; the appliance verification limits below still apply.

## Portable Docker/VM appliance — December 4, 2026

The optional `appliance up` launcher uses a QEMU guest inside a non-root Docker
container. The existing `up` host installer remains the default; Compose and Helm
are unchanged.

Confirmed in a real Linux Docker Engine on ARM64:

- The appliance image built successfully, including checksum verification of the
  pinned Ubuntu 24.04 guest disk and the bundled source archive.
- The guest booted with software emulation (TCG), **without KVM**, inside a read-only
  container running as `10001:10001`, `privileged=false`, with all capabilities dropped,
  no host bind mounts, and no passed host devices.
- Cloud-init completed, systemd reached `running`, and key-authenticated SSH over the
  container-loopback management port worked. No guest SSH port was published.
- Guest-to-container source transfer passed SHA256 verification. Download of the
  installation script using the guest's Python (without assuming curl) and shell
  syntax validation succeeded.
- A transient systemd oneshot unit with the installer's service properties reached
  `Result=success`, `ActiveState=active`, `SubState=exited`.
- A guest-disk marker survived graceful container stop/start **and replacement with
  the rebuilt image**, using the same Docker volume.
- 38 targeted appliance/native-installer/deployment tests passed. Ruff and shell
  syntax checks passed. The test guest used 2 GiB RAM for boot/lifecycle checks only.

Not verified by this run: the complete full-scanner installation inside the appliance,
public DNS/ACME issuance, an actual scan through this new packaging, KVM mode, amd64
boot, host power-loss recovery, and a distribution/kernel compatibility matrix.
Earlier native/archive scanner results below do not certify the new appliance.
This is portable packaging with demonstrated guest lifecycle, not production readiness
or a promise that every Linux kernel, architecture and resource size is supported.

## Docker prerequisite revision — December 4, 2026

Docker Engine is now a required, operator-installed prerequisite. Bootstrap checks the
local daemon before host changes; it no longer installs or starts Docker. The earlier
VM package-installation evidence below applies to the previous automatic-Docker path.
The revised path passed 28 targeted installer/deployment tests, Ruff and shell syntax checks; full all-scanner installation
was not rerun for this revision.

## Clean-host bootstrap — December 4, 2026

- Fresh Ubuntu 24.04 minimal ARM64 VM, without Docker preinstalled: host preparation
  completed successfully and installed Docker Engine 29.1.3 from distribution packages.
- Python 3.12.3, rootless Podman, Netavark and cgroup v2 were confirmed; the amd64
  binfmt interpreter was enabled with the fix-binary flag for container execution.
- 26 targeted installer/deployment tests passed, including input validation without
  state changes, existing-engine preservation, local Docker context selection and
  rejection of unsupported kernel/OS configurations. Shell syntax and Ruff passed.
- The new bootstrap fetches an exact Git commit over HTTPS; no live credentials,
  databases or developer configuration are part of the downloaded source.
- Full installation through public HTTPS, all-scanner execution and reboot recovery
  were **not** rerun on this fresh VM. Debian 13 and amd64 clean-host end-to-end
  acceptance remain outstanding. Previous archive tests below are separate evidence.
- The verification VM was stopped after the checks; it is not a production service.

## Separate archive installation — November 30, 2026

The tested deployment bundle is `devard-20261130-389f1723c2e0.tar.gz`, source commit
`2c31f0e366369d7c477edf92dacc59ac5b49530a`.
SHA256: `94ea13d957da8541701c1acbed11099fb200b0b656c4d4b3e556e5ccdfe38e8e`.

It was deployed to a separate Docker Compose installation, not the development database.
The existing local GitLab was reused with dedicated private projects and project runners.
Credentials and private test state are not included in the bundle.

### Confirmed behavior

- Real Semgrep, Gitleaks, Syft, Grype, Trivy, OSV, and Checkov execution: 23 findings.
- Real GitLab CI with eight engines including CodeQL. A vulnerable commit failed Gate
  with actual Trivy/Grype/OSV/CodeQL findings.
- Real SonarScanner submission and retrieval. Pipeline 90 failed on new-code coverage
  (0% versus 80% required). Rules were not relaxed. Pipeline 92 passed on the dedicated
  clean branch with Sonar's first-analysis baseline behavior; this does not prove 80% coverage.
- Devard SSO against a separate Keycloak realm: unknown identity denied; provisioned
  user had no projects until Viewer assignment; admin endpoint denied with 403.
  Password login remained available. Test Keycloak used dev mode, not production IdP configuration.
- ZAP Baseline completed with 8 findings; Active completed with 10 findings.
- Nuclei: 1,173 rules, 877 forwarded requests, 3 out-of-scope blocks; engine finished,
  coverage remained partial.
- Nikto with a 1,200-second allowance: 7,240 rules, 8,522 forwarded requests,
  100 scope blocks, 4 invalid requests, 2 upstream errors; engine finished, coverage partial.
- Gateway diagnostics distinguish bounded reason codes without exposing request secrets.
- HTTPS Form, Bearer, and Cookie authentication verified on an owned test target.
  Each completed create/extract-ID/read/update/delete/verify-absence API workflows.
- Invalid Bearer credentials produced auth_failed; an untrusted CA produced tls_failed.
  Both prevented scan launch.
- Exact-SHA import of a real private fork MR completed. This is not a complete fork CI run.
  Unverified merged-result/train refs were denied; the installed GitLab was Community Edition.
- DAST diagnostics and additional regressions: 24 + 56 tests passed. Browser follow-up:
  13 checks and no JavaScript errors. TypeScript and changed-file Ruff checks passed.

The original detailed evidence log is retained in
[the historical report](../../docs/archive-integrations-verification-2026-11-30.txt) in Russian.
This English summary does not replace original run IDs and observations.

## Earlier package checks

On November 30, control/web images were built on Linux ARM64. Forty-eight production,
package-integrity, and password-login tests passed. Both reused-state and empty-volume
Compose smoke installations became healthy. PostgreSQL/S3/Temporal initialization,
bootstrap, HTTPS login/profile/logout, and an initially empty portfolio were observed.

A separate local change-validation run covered 147 tests, real ZAP Baseline, and seven
static scanners. These are separate observations, not scans from the fresh smoke database.
On November 26, an earlier empty-volume installation passed 96 authentication, access,
profile, administrator, and enrollment checks. The Temporal config path was repaired.
Desktop/mobile login views were checked without horizontal overflow.

## Remaining limits

- Full production readiness and all historical acceptance scenarios are not established.
- All CodeQL/Sonar language/build combinations have not been exercised.
- Target-application DAST OIDC is not verified on the new installation; Devard SSO is a different flow.
- Direct GitLab release enforcement, sustained load, failure recovery, and off-host recovery
  need further acceptance. Positive merged-result/train tests need a suitable GitLab edition.
- Partial Nuclei/Nikto results are not converted into PASS by weakening restrictions.
- Public ACME/DNS and x86_64 runtime on the destination server were not proved by local ARM64 tests.
- The newer Docker starter provisions initial project-scoped workers and SonarQube;
  this does not prove multi-node provisioning or full UI-based SSO configuration.
  Local CA/.invalid domains are test infrastructure, not deployment defaults.

Bundles are built from tracked allowlisted files. RELEASE.json identifies the source commit;
SOURCE_MANIFEST.json records file hashes. Validate after extraction with
`python3 -m infra.production.verify_release`. A passing CI run or manifest check is not
production certification.

## Docker sibling executors (2026-12-04)

Added an explicit `./devard docker up` candidate without changing the native,
control-plane Compose, VM appliance or Helm commands. The installer builds a
separate executor image, prepares the existing pinned tool profiles, enrolls the
starter project's static/DAST/Sonar identities and assembles the full Compose stack.

Verified in this change:

- Production executor Dockerfile built successfully on the ARM Linux test host,
  installing dependencies with hashes. Initial registry DNS failure was corrected
  in the test host; no registry pin/checksum checks were disabled.
- Docker Compose accepted the generated full executor manifest.
- Real Docker preflight checked cgroup v2, seccomp, CPU/memory/PID support and image
  digest/architecture from a non-root worker container.
- Actual Gitleaks 8.30.1 clean and synthetic-secret archives passed through the
  new Docker Runtime. The vulnerable run returned exit 10, generated a finding
  and redacted the synthetic secret; clean returned exit 0 with no finding.
- An independently running watchdog removed a timed scanner after the launching
  worker exited. Scanners ran as sibling containers without privileged mode.
- All 397 unit tests passed (13.78 seconds); Ruff and shell syntax checks passed.
- Unit regressions cover existing launch routes, Docker option translation,
  application-argument preservation, refusal without a current watchdog, deadline
  cleanup and the separation of application services from Docker socket access.

Not verified: complete fresh HTTPS installation using this new command, actual
execution of every other scanner through this packaging, GitLab CI, SSO, recovery
or multi-node behavior. Existing evidence for native deployments does not certify
this new packaging. The new method remains a deployment candidate.

### Pre-publication review (2026-12-04)

The additional review found a first-install defect: copied worker identities could
be mode 0644, which the worker's private-file validator correctly rejects. Identity
installation now uses atomic owner-only writes and assigns UID/GID 1000. A real
non-root Docker worker accepted the resulting file without relaxing validation.

Watchdog and shutdown selection are now restricted by an installation-specific
executor label. A real Docker check removed an expired container from the selected
installation while leaving another installation's labelled container running.
Installation also rejects another state's existing Compose containers, orphaned
Devard volumes and existing Sonar resources instead of implicitly taking them over.
The container takeover guard was exercised against the existing Linux test fixture.

All 401 unit tests passed (13.97 seconds). Ruff and shell syntax checks passed.
Real clean/vulnerable Gitleaks jobs passed again using the production executor
image. Full fresh HTTPS deployment and all-engine acceptance are still pending;
these local checks are not authorization to describe the new method as fully
verified. No GitHub push was performed during this review.
