# ADR 0018 — Live merge admission and Security Hold

2026-11-19. Implemented and exercised on the dedicated GitLab CE 19.5.6 stand.
This supersedes ADR 0017's delayed-merge freshness limitation for the bounded scope
below. It does not declare full MVP or production readiness.

## Enforcement boundary

A completed green pipeline is historical evidence, not an evergreen merge permit.
An explicit AppSec merge service checks the current same-project detached MR source
SHA, current successful head pipeline and mandatory successful job, allowed runner,
current connection/trust revisions, immutable policy and replayable PASS inputs,
expiry, project security revision and applicable active Holds. It also verifies
protected target settings: direct push disabled, merge role Maintainer, no force
push, merge commit required, squash disabled. A second check immediately before
calling GitLab must match the captured source and target SHAs and authorization.

GitLab CE cannot restrict merge to an individual bot through Premium user-specific
protected-branch rules. A project pre-receive server hook therefore enforces the
boundary for GitLab UI/API and Git pushes. Only the configured project merge bot,
web protocol, one configured target update, a two-parent merge against the exact
captured old target and source SHAs, and a short-lived AppSec permit are accepted.
Source branches remain writable under ordinary GitLab permissions.

The hook signs its actual ref/parent/new-commit evidence using a project HMAC key.
The internal endpoint requires that signature and the one-attempt random nonce
embedded in the broker-generated merge message. Only a nonce hash is saved in the
AppSec DB. The permit binds project, bot, ref, old target, source and new merge SHA;
it cannot authorize another commit. Repeat receipt for the same SHA is idempotent.
Expired, changed, forged or unavailable authorization fails closed. No project code
is checked out or executed by the hook. Errors disclose no capability or credential.

The source credential remains read-only. A separate project-scoped merge bot token
with API scope and its hook key are kept in the independent mode-0600
`APPSEC_GITLAB_MERGE_CONFIG` file, never source bindings, browser responses, scanner
profiles or CI artifacts. Maintainers select only administrator-provisioned refs.
Its project role can perform other GitLab API operations, so compromise of this
trusted control-plane credential is an administrative threat, not a narrow merge-only
GitLab token guarantee. Source/scanner flows never load the merge config.

## Holds and authority

Security Approver alone has `gate:hold`; project Owner/Maintainer/Analyst do not
inherit it. Existing membership service rejects self-grant of Security Approver.
A Hold has a required reason, expiry within seven days, creator, optional MR IID,
and explicit release actor/reason/time. Writes and audit are one transaction.

Creating or releasing any Hold increments the project security revision. MR-scoped
Holds block their MR directly; the revision conservatively invalidates older PASS
results throughout the project. Expiry/release never revives an earlier green result.
A new trusted CI job/check must capture the current revision. Historical evaluation
and input hashes remain immutable; current metadata shows Hold/context invalidation.
Hold snapshots are replayable gate inputs; standalone manual gate evaluation is not
a replacement for the gate saved on the current CI check.

## Transactions and uncertain outcomes

Persist an armed MergeAttempt before any remote mutation. Unique(project,
idempotency-key), actor and payload checks prevent a second PUT for a repeated
request. An unresolved attempt blocks another attempt for the same MR.

Project `FOR NO KEY UPDATE` locks serialize broker admission, Hold changes, and
project administration. The broker holds that lock across final validation and the
GitLab call. The hook locks only its MergeAttempt (`of=self`), independently commits
its receipt and audit, and never waits for the Project lock. The weaker Project lock
allows FK key-share checks for that independent receipt/audit. Cross-connection tests
exercise this ordering, including a concurrent Hold waiting behind merge admission.

After an HTTP timeout or lost local DB commit, report `unknown`, never blind retry.
Reconciliation reads GitLab MR state, source SHA and merge SHA against the durable
hook receipt. A permit-free expired open attempt can be rejected safely. A consumed
permit with unresolved outcome stays blocked for operator investigation. A rejected
remote response after a consumed permit is also uncertain. A matching merged MR can
be recovered after the local commit is lost.

This is serialized **admission**, not a distributed atomic transaction with GitLab's
physical ref write. A Hold ordered after permit admission cannot retroactively undo
a merge. Late callbacks recheck current Hold/revision/expiry and cannot mint a new
permit after the attempt becomes unknown/expired. GitLab/host admins who remove or
replace the hook, alter trusted code/credentials or bypass Gitaly are outside this
boundary. A missing hook cannot be attested just by checking a local hash; installation
and administrative integrity of the GitLab server are required assumptions.

## Local installation and acceptance

`infra/dev/gitlab/install_merge_hook.py` targets only the dedicated acceptance project.
It refuses unrelated custom hook files, creates a separate project bot, installs
sealed hooks with `gitaly hooks set`, and updates the existing branch protection
atomically via Rails. CE PATCH silently ignores access-level update fields, so the
installer verifies the resulting access levels instead of trusting HTTP success.
It never temporarily unprotects the branch. Existing unknown hooks need manual review.

The GitLab container reaches the loopback-only API tunnel through a dedicated Docker
bridge relay accepting only the bounded signed permit path. It is a local HTTP stand
exception, not a production transport design. A readiness probe waits for a real
403 from admission before reopening merge access or testing a restarted relay.

Evidence: `.local/evidence/gitlab-merge.json`. Real four-scanner PASS, direct native
merge denial, expired-gate probe (temporary expiry change restored afterward), wrong
SHA rejection, Hold denial, release remaining stale, a new CI PASS, relay outage
refusing merge, then successful broker merge and matching server receipt. No seeded
scanner success or fabricated PASS is used in this runtime acceptance.

## Not included

Merged-result/fork/train/tag/release policies, risk waivers/approval, target-tree
analysis, ASOC runner credential rotation/revocation and independent complete MVP
acceptance remain separate. TLS, stable DNS, hook distribution across production
Gitaly/Praefect nodes and credential secret-store operation are deployment work.

References:
- https://docs.gitlab.com/administration/server_hooks/
- https://docs.gitlab.com/api/protected_branches/
- https://docs.gitlab.com/api/merge_requests/
