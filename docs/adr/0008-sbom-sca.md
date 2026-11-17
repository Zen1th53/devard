# ADR 0008: Syft SBOM → offline Grype

Static plan, when both operator profiles are configured: Semgrep, Gitleaks, Syft,
then dependent Grype. New jobs only; old runs are not silently changed. No package
installation, source execution, build or dependency resolution over the network.

## Formats, storage and graph

Syft 1.57.2 generates CycloneDX 1.7 from a validated ZIP working tree. Official
Apache-2.0 CycloneDX schemas are vendored and validated offline with a local
referencing registry (no schema fetch during parsing). SBOM/SBOMComponent rows
project package ref/name/version/purl/licenses; file components are not packages.
The full standard JSON stays in S3 under source-sensitive artifact authorization.
Viewer can read scoped inventory metadata, but cannot download raw artifacts.

Syft diagnostics are kept only in bounded scanner tmpfs. Trusted runner appends a
standard metadata property appsec:runtime:diagnostics-present to the BOM; no log
text is uploaded. The published artifact is this annotated standard BOM, not a
byte-for-byte raw Syft output. Any warn/error diagnostics, absent execution marker,
unresolved versions/PURLs or npm package.json without a lockfile prevent complete
inventory coverage. Empty catalog is unsupported, not proof of no dependencies.
The exact published artifact hash is the input hash consumed by Grype.

ScannerJob.depends_on and input_artifact bind Grype to the accepted Syft artifact.
Temporal admits root jobs only. Under run lock, dependency release rejects cycles,
cross-run parents, failed upstream or missing accepted artifact. Empty inventory
skips Grype with unsupported coverage and no fabricated attempt/result. A partial
nonempty inventory can be scanned, but Grype inherits partial coverage. Overall
run cannot be completed/complete in these cases. This is separate from future gate.

## Images and database

Verified rootless Linux ARM64 debug images supply a fixed busybox collector:
- Syft ghcr.io/anchore/syft@sha256:7d70d41217d56c9e9fde67424b8ac019727036e66023fca206a645be44b46610
- Grype 0.122.0 ghcr.io/anchore/grype@sha256:7b1977790a037755211e9d3c3c42edd0c0ab6f8354464a85368f2cd23b89dad3

Each job freezes engine/config digest/version/platform. The fixed shell collector
launches only trusted argv; source options/config/hooks are not executed. Existing
network-none, readonly rootfs/input, non-root, seccomp and CPU/RAM/PID/time limits
remain. Grype reads a separately prepared readonly DB; auto-update and app-update
checks are off. No source is mounted during online feed preparation.

Prepared DB schema v6.1.10, built 2026-11-17T06:20:58Z, SQLite SHA256
303ba44739343769e0e15bd0d50af62e142491b256bb533a8cfaf13ab00ca1b7.
Source archive checksum from Anchore listing/import:
3f0cbdbc9d40fb69eaeacec1869b27a8c74f1894108804ace8b7468513e2df07.
Snapshots are stored in hash-named guest directories, never overwritten in place.
API freezes public DB metadata; guest path comes only from local runner allowlist.
Runner streams SHA256 of actual SQLite before execution. API/report parsing checks
engine/version/schema/built/source/validity, with max DB age 72h. Stale DB blocks
new profiles or fails execution; it never means clean. Old results retain their
historical feed metadata and are not retroactively rewritten as current scans.

## Normalization and limits

Grype artifact identity must match an accepted SBOM ref/name/version/PURL. Aliases
are grouped only from reported relatedVulnerabilities; canonical CVE preferred
when present. sca-component-v1 identity includes component ref/PURL/version/context;
different components are not merged merely by CVE. Duplicate reported alias
observations remain separate observations sharing a finding; highest normalized
severity is retained with original severities on observations. Fixed versions,
advisory, CVSS, CWE and affected ranges are copied only when reported. Source line
numbers are null, dependency type unknown, verification scanner-claimed. No claim
of reachability, exploitability, license compliance or complete language coverage.

The pinned Juice Shop source has no lockfile: inventory and SCA remain partial.
A controlled exact-version package-lock input produces real lodash 4.17.20, MIT,
and four Grype matches including reported CVE-2021-23337 and fixed version 4.17.21.
This fixture is scanner input, never substituted output. Local macOS sleep caused
failed Juice Shop runs; the same bounds were retained and foreground caffeinate
smoke completed in 42 seconds with all four jobs and honest partial coverage.

Syft/Grype source licenses: Apache-2.0. References:
https://github.com/anchore/syft/tree/v1.57.2
https://github.com/anchore/grype/tree/v0.122.0
https://github.com/CycloneDX/specification/tree/1.7/schema
https://oss.anchore.com/docs/guides/sbom/conversion/

Final independent MVP review, GitLab exact-SHA gate and triage remain outstanding.
