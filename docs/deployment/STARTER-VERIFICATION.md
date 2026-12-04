> These results concern the native host installer, now invoked as `./devard up --native`. They do not certify the newer portable appliance.

# Single-host starter verification — 2026-12-03

Testing used a dedicated Ubuntu 24.04 ARM64 VM, separate from the existing Devard
and GitLab installations. The control plane was initially created empty with the
four-engine starter, then upgraded to the expanded installation. The VM used 6 vCPU
and 16 GB RAM. A test data disk held the public tool/database cache.

HTTPS used a locally trusted CA. Public DNS and ACME issuance were not tested.
Production requires a real hostname and reachable ports 80/443; the installer does
not disable TLS verification.

## Real execution evidence

| Check | Observed result |
|---|---|
| HTTPS password login, source upload, scan creation, logout | Passed through the normal API |
| Semgrep, Gitleaks, Syft, Grype, Trivy, OSV, Checkov, CodeQL | All eight jobs succeeded with complete coverage on the supplied fixtures |
| Vulnerable fixture (lodash 4.17.20, Python and Dockerfile) | Gate FAIL |
| Clean fixture (is-number 7.0.0, Python and Dockerfile) | Gate PASS |
| Separate CodeQL Flask fixture | Real `py/flask-debug` finding, successful execution |
| ZAP baseline against an owned isolated HTTP fixture | Completed, four findings |
| Nuclei baseline, including the controlled request adapter | Completed, four findings |
| Nikto active against that fixture | Three findings; partial coverage at the deliberately short 120-second test budget |
| SonarScanner → private SonarQube/PostgreSQL | Real analysis completed with SUCCESS; analysis ID and submitted revision matched |

The DAST engine tests used the real runtime and a dedicated rootless internal network,
with locally constructed test leases. They do not replace an end-to-end UI approval
acceptance test. The Sonar test exercised the worker's scanner submission and checked
the real server result; it did not create a GitLab pipeline. The CodeQL engine fixture
used a minimal test API transport in addition to the real eight-engine API runs.

No Gate thresholds or database freshness checks were relaxed. An additional empty
npm dependency lockfile produced OSV exit 128 and a failed run, rather than a false
clean result. The successful clean fixture contained an actual dependency to exercise
SCA. Not every language, build system or input shape has been tested here.

## Setup fixes exercised

- Native CodeQL bundle/tool hashes are selected for the runner architecture.
- Private umask 0077 staging remains readable by isolated source-check containers.
- Netavark and Aardvark provide container DNS inside isolated DAST/Sonar networks;
  Ubuntu's minimal CNI-only installation was insufficient.
- Sonar pulls use fully qualified registry names. Its generated accounts satisfy
  password complexity requirements; interrupted provisioning can resume.
- The upstream pinned SonarScanner CLI image is amd64-only. Its Java runtime and
  real analysis were tested with host binfmt/QEMU on the ARM64 VM.

Public CodeQL archives were reused from a checksum-verified local cache. The Nuclei
cache was generated with `git archive` from pinned commit
`1ad258956016afba455d4284539812eb24be690a` and checked against its pinned SHA256.
Slow upstream downloads were interrupted before reusing this cache. This is not a
successful clean-network-download benchmark for every dependency.

## Repeat installation

The complete `sudo ./devard up` command succeeded after the fixes, with actual
heartbeats from all three project-scoped identities. All five managed user services
were active. Initial credentials and installation identity checksums remained unchanged.
PostgreSQL files retained UID/GID 999:999 across repeat installation. The updater now
changes ownership only for source/configuration paths, never the rootless image store
or database volumes. The API read a persisted Sonar analysis through the private TLS
gateway with certificate verification enabled. Stopping both Sonar containers and
starting the worker through systemd restored the backend and preserved that analysis.

## Automated checks

- Offline checks: 345 tests passed; design/contracts and lint checks passed.
- Focused API integration checks: 31 passed, one environment-dependent test skipped.
- Coverage includes CodeQL attempt leasing/revocation, native architecture metadata,
  scoped/idempotent runner bootstrap, DAST tools not granting target access, exact
  Sonar revision checks and ref isolation, database checksums and archive validation.

## Remaining acceptance scope

Native AMD64 execution, all supported language/build combinations, full Nikto coverage,
GitLab CI pipelines, UI approval flows, SSO, public ACME, multi-node HA, load testing
and disaster recovery were not revalidated by this expanded-installation test.
This report is evidence of the listed checks, not production certification.
