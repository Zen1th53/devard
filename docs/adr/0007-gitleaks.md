# ADR 0007: Real Gitleaks job with pre-upload redaction

The configured local static plan now creates required Semgrep + Gitleaks jobs.
Gitleaks is opt-in by operator profile; unconfigured deployments remain explicitly
Semgrep-only. Existing runs are unchanged. The button is “Запустить анализ”, job
cards show each engine, and finding downloads are labelled by scanner.

Pinned engine: Gitleaks v8.30.1, linux/arm64 image
`ghcr.io/gitleaks/gitleaks@sha256:6b2d52241f9d176fc59e6e3b026ea52c98f390070587d9475d6ee2bc64941815`.
Version/platform/digest/rootless/cgroup/seccomp preflight executed in Linux. The
upstream tagged MIT config (222 rules) and LICENSE are vendored in the adapter;
its SHA256 is operator-verified and frozen in each job. No latest tag, remote
rules fetch or source-provided configuration is used during execution.

## Boundary and protocol

Gitleaks `dir` scans the ZIP working tree, not Git history. Network is none,
source/config read-only, non-root UID, same CPU/RAM/PID/time limits as Semgrep.
The Alpine image has no Python; a fixed trusted shell collector launches fixed
argv, suppresses stdout/stderr, writes exit status and holds the bounded output
tmpfs until collection. Shell arguments never come from source files/user options.
Inline gitleaks:allow and source .gitleaksignore/.gitleaks.toml cannot suppress the
trusted policy. Archive/decode depth are zero; no source hooks/builds run.
Findings use a dedicated exit code 10; codes 1/2 are tool failures, not accepted
findings exits. Runner and API cross-check exit code against report emptiness.
Successful command coverage is scoped to this dir/config mode, not complete
language/history/encoded/nested-archive coverage or credential validity.

Raw Gitleaks JSON exists in scanner tmpfs and bounded runner memory only. It is
read through podman exec cat, never podman cp to a host report file. A whitelist
redactor discards Match/Secret/Description/commit/author/message fields. It emits
only known rule, manifest path, coordinates, `[REDACTED]` and keyed secret digest.
API validates this strict envelope BEFORE putting any report blob in S3, and
revalidates during finalize. Gitleaks evidence snippet is always `[REDACTED]`.
Failures never log raw scanner output or exception contents.

A live Gitleaks capability can POST redaction-key (no-store). This returns only
a project-scoped key derived via HMAC-SHA256 from APPSEC_SECRETS_HMAC_KEY and
project UUID; global key never leaves API. Project key stays in trusted runner
memory and is never passed into the scanner, profile, workflow or browser.
HMAC(secret) participates in secret-hmac-v1 identity with project/rule/path, not
line number; key_id is recorded for rotation provenance. Rotation changes identity.
Backend checks report structure/path/rule/key epoch; it trusts the runner to compute
HMAC and coordinates. It cannot independently verify a secret it never receives.

This redaction guarantee concerns Gitleaks reports/evidence. Original source ZIP
and existing source-sensitive SAST reports/snippets still contain source content;
they are not rewritten by the secrets adapter. Source access and raw downloads
remain permission guarded. No “all stored source is secret-free” claim is made.

## Validation

Real positive and negative synthetic credentials ran through BOTH engines and
Temporal; raw value absent from stored scanner reports and evidence in the test.
Source-provided suppression config/comments were ignored. Synthetic secret is not
valid and no provider validation/network request occurs. Positive report HMAC
matches independently computed project HMAC. Real browser verifies two jobs,
masked snippet/download and Viewer denial. Regression includes Juice Shop, OIDC,
SSE and retry history. Unit/API checks reject unredacted/extra fields before blob
storage and verify key capability scoping/revocation. Optional live scanner config
is isolated from deterministic pytest plans, enabled explicitly in adapter tests.

Local evidence: .local/evidence/gitleaks.json, gitleaks-finding.png; original ZIP
remains source-sensitive. Syft/Grype, GitLab, triage/gate and final independent MVP
review remain outstanding.

Sources: https://github.com/gitleaks/gitleaks/tree/v8.30.1,
https://github.com/gitleaks/gitleaks/blob/v8.30.1/config/gitleaks.toml,
https://github.com/gitleaks/gitleaks/blob/v8.30.1/LICENSE.
