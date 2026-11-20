# ADR 0026 — Independent target-specific DAST gate

2026-11-19. A DAST PASS is a verdict about the approved target environment, not a
Git commit or a permission to merge code. No fake SourceSnapshot, static ScanRun or
CICheck is introduced. DastGateEvaluation has a DastTarget and independent immutable
PolicyVersion/input hash/evaluation/reasons/expiry.

The server-pinned `dast-target-v1` policy requires the latest non-healthcheck
baseline from both Nuclei and OWASP ZAP, complete successful coverage, current target
revision and independent approval, approved pinned profiles, current target/auth
configuration proof and live runner authority. Missing, partial, failed, unknown,
unverified or pending evidence never passes. High/Critical findings block; triage
status and waivers do not suppress DAST observations in this policy. Immutable
DastOccurrence.evidence severity controls the result, not a mutable shared Finding.

The run captures `binding_sha256` at creation. This is a server-keyed HMAC over the
approved target/revision/approval/network/scanner configuration, selected auth
profile and expected identity, OpenAPI hash and RPS. It exposes no token or password
hash oracle. Current configuration must match the captured proof and exact profile.
The worker also checks this binding before processing. Old runs without a captured
proof are not retroactively certified: they require new scans.

Inputs capture the latest run per scanner, health/auth evidence, runner identity
revision/current authorization, report/finalize hashes, scanner profile hashes and
immutable occurrence evidence/hash. The pure evaluator replays only those inputs.
Expiry is the minimum completed-run time plus 24 hours, never evaluation time plus
24 hours. A healthcheck does not replace coverage. A new baseline invalidates a
previous PASS until the new required evidence is evaluated; old green runs are not
silently selected after a later failed or pending scan.

Project Holds block; security revision changes, target approval/revision/auth/profile
changes, runner revocation/rotation and newer baselines invalidate a saved PASS.
Historical status/input hashes/replay remain unchanged. Evaluation and audit commit
atomically, with Project-first locking consistent with runner/finalize paths.

Deployment provenance is explicitly `unknown` and authorization_scope is
`target-only`; `code_merge_authorization` is always false in policy, captured inputs
and response. The target gate cannot be used as a static GitLab merge gate or prove
that a particular source commit is deployed. A future release policy must require
an independently verified deployment mapping before combining those domains.

GET/POST `/projects/{id}/dast/targets/{target_id}/gate` uses project permissions and
session CSRF. POST accepts no user policy fields. DastGatePanel shows target-only
scope, requirements, effective/historical status, expiry, reasons and finding links.

Focused integration tests cover full PASS and immutable replay/TTL; mutable Finding
severity cannot weaken frozen observations; missing/partial/unknown/unverified
scanner/auth/profile/runner/report conditions; healthcheck exclusion; new pending
baseline, Hold, auth rotation, expiry, role/CSRF/body boundaries and audit rollback.
Fixture run states isolate policy; actual DAST scanner execution belongs to the
separate controlled runtime acceptance.
