# ADR 0021 — Independent, expiring source-bound risk waivers

Implemented 2026-11-19 as a bounded finding/source workflow. This is not an
organization-wide policy editor or a blanket rule suppression mechanism.

## Authority and lifecycle

Developer may request acceptance of a known High/Critical Semgrep or Grype finding
on a recorded source snapshot. Required fields: rationale, compensating controls,
expiry within 30 days and an occurrence-backed snapshot. Requesting an unknown
severity, a secret, a different project's snapshot or a snapshot without that
finding is rejected. One unexpired pending request per finding/source is allowed;
an expired pending request does not prevent a new request.

Only an independent Security Approver may approve or reject. Even a requester who
also has Security Approver cannot decide their own request; a DB constraint also
forbids a requestor/decider match. Approval cannot extend the requested expiry.
Reasoned revocation requires Security Approver. Revision preconditions reject stale
browser decisions. Read-only participants may inspect history but cannot request
or decide. Project/ancestor RBAC and session CSRF remain mandatory.

Request/decision/revocation and their AuditEvent use one DB transaction. Approval
and revocation increment the project's security revision; old PASS results require
a new evaluation/CI check. The immutable row records reviewer/reasons/deadline and
original snapshot, and remains available after expiry or revocation. Current
validity also requires the approving account to retain waiver approval authority.

## Immutable scope

A request records an immutable source-context digest, rather than granting an
exception to every future occurrence of the finding. GitLab scope includes instance,
project/repository, branch/ref, exact commit and tree SHA. A repeated source fetch
of exactly that context can use the approval even though SourceSnapshot UUID and
transport ZIP bytes differ. A different commit, branch or repository cannot.
ZIP scope is the exact archive SHA256. The originally requested snapshot UUID stays
in the approval evidence for provenance.

## Gate interface and policy compatibility

Existing immutable v1 policies do not honor waivers. A newly pinned policy must
explicitly set `waiver_mode: finding-source-v1`. Gate capture uses
`waivers.capture(project_id, source, archive_sha256, observations, evaluated_at)`
to save bounded safe approval evidence as `inputs.risk_waivers`.

The pure `waivers.applicable(observation, inputs, policy)` helper checks finding,
source digest, known eligible severity/scanner, independent actors, evidence
revision, approval/evaluation time, expiry and required reasons/controls. It may
remove only that ordinary finding's blocking-severity condition. It cannot suppress
secrets, unknown severity, missing/incomplete scanner coverage, bad provenance,
source identity errors or a Security Hold. The evaluator clamps its TTL to every
actually applied waiver's expiry. A current PASS must also call
`waivers.live_validity(inputs)` to reject revoked/expired approvals or reviewers who
lost authority. Historical inputs and replay never change after revocation.

A waiver approval alone does not create PASS. A fresh evaluation against an
explicitly waiver-enabled pinned policy and complete coverage is still required.
The current expiry deadline is auditable through the approval and gate capture;
time advancing does not mutate or silently renew a historical approval.

## Surface and verification

Finding details expose WaiverPanel: immutable source selection, rationale, controls,
expiry, independent decision/revocation with required reason, status and history.
GET/POST `/findings/{id}/waivers`; POST `/waivers/{id}/decision` and
`/waivers/{id}/revoke`. Model RiskWaiver is registered by core.models and migration
0018. Responses contain no credential, raw secret, or new source-code access.

Focused integration checks cover role/IDOR/CSRF boundaries, self-decision denial,
expiry bounds, unknown/secret/snapshot rejection, stable source scope, request
replacement after expiry, independent approval/revocation/revision history,
immutable replay versus live authority revocation, and audit rollback. Fixture
observations isolate workflow behavior; actual scanner acceptance belongs to the
integrated runtime suite.
