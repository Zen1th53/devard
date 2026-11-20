# ADR 0025 — Comparable finding lifecycle, reversible correlation and GitLab issues

Implemented 2026-11-19. Scoped to the existing immutable-source static scanners and
explicit project-level issue integration; not a promise of arbitrary cross-tool
semantic equivalence or Jira support.

## Comparable remediation proof

A FindingContextState records finding, GitLab repository/ref lineage, scanner,
full run/scanner profile digest, first/last seen and checked runs, fixed-in run,
status and revision. FindingLifecycleEvent records automatic transitions; a unique
FindingReconciliation per run makes retries idempotent.

Only successful completed runs with full coverage from every participating job,
required scanner status, full (not diff) scope and known GitLab branch lineage can
prove absence. The scanner image/version/rules/parser/database/profile must match
exactly. Gitleaks additionally requires a captured fingerprint_key_id; legacy
profiles without it are not used for auto-closure because HMAC key rotation could
otherwise appear to fix an unchanged secret. Missing or disabled scanners/rules, changed profiles, partial/failed/diff
output, unknown ZIP lineage and immutable tag release artifacts never provide a
branch remediation baseline. Baseline lookup is bounded and conservative: no
comparable baseline means no absence claim. Each ref has independent context state.
An older run finishing late cannot overwrite a newer checked clean baseline,
including when the newer run contains no findings at all.

Absence resolves only the affected context. A shared Finding becomes globally
resolved only when **all known occurrence contexts** have comparable resolved
states; an unknown ZIP context or another open ref prevents that projection.
Reappearance reopens the context/global resolved state. Ambiguous fingerprints are
not auto-closed. Manual disposition is preserved. A manual resolution written after
the new run began is not overwritten by its late result. Automatic changes bump
the finding triage revision so a stale manual browser decision conflicts.

Normal finalize calls reconciliation after aggregate_run; the helper does nothing
until terminal state and never changes observations. Historical completed runs can
be reconciled explicitly by Security Analyst. Findings expose per-context state and
run-linked transition history. Source-only detached MR analysis remains source-only;
this lifecycle does not claim deployment or merged-tree verification.

## Cross-tool relationships

CorrelationLink is a canonical same-project pair of Findings, a hypothesis or
confirmed relationship, active flag, revision, reason and responsible analyst.
CorrelationEvent preserves each change. Creating, confirming, cancelling and
restoring a link require finding:triage, a reason and current revision. Cross-project
and self-links are denied. Both Findings, all Observations, Occurrences and gate
inputs remain intact. Coincident CWE or similar titles are never automatic merge
proof. Cancelling a relationship is reversible and does not erase history.

## Explicit GitLab issues

IssueTracker binds a project to an administrator-provisioned credential reference.
A separate mode-0600 `APPSEC_TRACKER_CONFIG` (default
`.local/gitlab-tracker.json`) stores API token and approved instance/project/bot
identity. Source and merge credentials are not reused. Maintainers may provision a
credential through Home using only an organization-approved GitLab instance. The
service verifies active identity, API scope and project issues availability. No
credential is returned in a response. A DB credential digest prevents a private-file
replacement whose DB/audit commit was lost from silently becoming authorized;
operator revalidation is required if those stores become inconsistent.

Security Analyst explicitly requests a confidential GitLab issue. The public
payload contains only canonical finding UUID and normalized severity, plus a stable
integration reference. It omits source paths, snippets, raw evidence, scanner text
and local justification. Scope and data exported are shown in the UI before create.
An external issue state is a task-management signal; closing it never resolves the
finding, approves a waiver or changes a gate.

A durable IssueAttempt is committed before POST. Idempotency key, actor, finding
and reason are checked; an unresolved attempt blocks a second create. On timeout
or lost local commit, status is unknown. Reconciliation searches the configured
project for the exact attempt reference and expected bot author, and never POSTs a
second issue. A forged reference from another author is not adopted. Ambiguous or
missing remote matches remain unresolved for operator review. There is no blind
retry or automatic abandonment of an uncertain remote write. FindingIssue preserves
remote IID/URL, state and explicit last sync. Binding changes cannot redirect an
existing attempt or issue to a different origin/project. Explicit bot rotation on
the same remote scope may read/reconcile old mappings, while reference adoption
still verifies the originally captured bot author.

GitLab project access tokens have broader API scope than an issue-only capability;
the private binding constrains the AppSec client but does not narrow GitLab's token
privilege. Credential administrators and GitLab infrastructure remain trusted.
Provisioning/rotation is independent from source fetcher/scanner profiles.

## Surface and verification

Modules: finding_lifecycle.py, correlations.py, trackers.py and corresponding model
modules. UI: FindingLifecyclePanel, CorrelationPanel, FindingIssuePanel and
IssueTrackerSetup. Contracts cover context/events, link/history, dedicated tracker
configuration, create attempt/reconciliation and state sync.

Focused integration tests exercise complete/partial/failed/diff/rule/ref/ZIP
comparability, absence/reappearance, independent branches, out-of-order completion,
non-destructive links, IDOR/roles, minimal confidential publication, idempotency,
unknown timeout, lost local commit, wrong API scope, sealed credential mismatch,
forged remote references and independent issue state. These use explicitly seeded
comparison/remote fixtures, not fabricated claims of scanner execution.

Real local GitLab issue acceptance is recorded in
`.local/evidence/gitlab-issues.json`: a dedicated API project bot creates one
confidential minimal issue, exact request replay returns the same attempt, and
remote close/state sync preserves the finding's state. A temporary analyst role is
removed afterward. No external human-facing tracker is contacted by acceptance.


Additional real acceptance: `.local/evidence/finding-lifecycle.json` records actual
four-scanner GitLab MR pipelines 59/60/61: observed/fail, comparable absence/pass
and resolved context/global status, then reappearance/fail and reopened state.
Both occurrences remain. The temporary MR is closed and its branch removed.

`.local/evidence/waivers.json` separately proves actual four-scanner ZIP fail ->
independent waiver approval -> v2 PASS with expiry clamp -> revoked current PASS,
while historical replay remains identical. Browser workflow checks use separate
real SSO contexts for requester/reviewer and clean up temporary reviewer grants.

The dedicated issue integration was subsequently rotated from the initial test bot
to a Developer (30) API project token, with old token revoked. Read-only state sync
preserves the existing issue mapping after authorized bot rotation. Future runtime
provisioning uses Developer, rather than the Maintainer role needed by source CI
metadata checks elsewhere in the platform.
