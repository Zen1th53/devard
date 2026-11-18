# ADR 0015 — Scoped CI token and protected-push gate context

Accepted for the first CI slice, 2026-11-18. Does not declare real GitLab enforcement accepted.

## Decision

Use a scoped bearer service token fallback until a GitLab OIDC workload exchange is
implemented. Maintainer/Owner with repository:edit and credential:write issues a
256-bit random token through the session/CSRF API. Return its plaintext once with
no-store; persist only SHA256. Default lifetime 24 hours, maximum 7 days; explicit
revoke is immediate. Bind to one platform project, one RepositoryConnection and
its revision. Removing issuer permissions, disabling the issuer or changing the
connection invalidates the identity. No global DRF bearer authentication: these
tokens work only at /ci/checks. No impersonation on human, source download or runner APIs.

POST /ci/checks accepts only the exact instance URL, remote numeric project ID,
pipeline ID, branch, commit SHA and source=push. The server reads GitLab's
`GET /projects/:id/pipelines/:pipeline_id` and the branch API using the approved
project credential. Require matching project/pipeline/ref/SHA/source, tag=false and
protected=true. Reject MR/merged-results/fork/tag/child/manual/scheduled contexts
until each has an explicit verification contract. Branch HEAD need not still equal
the pipeline SHA: fetch the GitLab-confirmed pipeline commit, not the current HEAD.
Normal interactive source imports retain their current HEAD/expected-SHA contract.

Create one CICheck and SourceImport per token/pipeline atomically. Pin the
static-gitlab-ci-v1 PolicyVersion when the check is created. Repeated identical
requests return the same check; changed context conflicts. The fetcher rechecks
identity and GitLab context before fetch and before committing snapshot/run.
GET /ci/checks/:id is accessible only with the issuing token. It revalidates GitLab,
then evaluates a terminal run once. Capture source plus CI context in the saved
GateEvaluation; mismatch or missing required scanner cannot pass. Subsequent polls
return that saved gate with effective expiry, never select a different run's latest
gate. Existing manual gate records cannot replace CICheck.gate. Revocation may leave
already scheduled scanner work running; it blocks further CI use of results.

The stdlib Python client checks context/check/policy continuity, rejects redirects,
does not inherit proxies, enforces HTTPS (explicit loopback-only test flag), uses
finite polling and exits zero only on pass. Errors, stale results and incomplete
coverage fail closed. The JSON artifact contains IDs/context, no source or secrets.
UI provides token issue, one-time display/hide, expiry/status and revoke in Scanning →
GitLab, plus client download and the YAML example. No token is put in query cache, localStorage or scanner profiles.

## Limits and next steps

A bearer fallback identifies the service holding the token; validating that a
pipeline exists does **not** attest which job is making the request. GitLab OIDC
claims/exchange and prevention of CI config/variable overrides remain separate work.
Store token masked/protected and use a trusted runner. The supplied YAML covers
protected branch push only, not pre-merge MR enforcement. `allow_failure:false` alone
does not prevent deleting/skipping the job or a deployment using another pipeline.
GitLab version/edition, protected branches, pipeline policies/merge checks and release
controls need real-instance acceptance. No commit status/webhook integration yet.
Runner credentials/revocation and manual policy hold are also separate slices.

## Validation

PostgreSQL tests cover token secrecy/CSRF/roles, expiry/revocation/connection/account
changes, cross-project/SHA/context rejection, protected branch/tag/MR checks,
idempotency, old pipeline SHA after moving HEAD, pinned gate replay/expiry and audit
rollback. Client tests cover exit codes, context mismatch, timeout, origins and
redirect handling. Protocol fixture E2E uses real Git HTTP, S3 and four real scanners;
it cannot substitute for real GitLab server/version/edition acceptance.

Official contracts consulted:
- https://docs.gitlab.com/api/pipelines/#get-a-single-pipeline (`project_id`, `sha`, `ref`, `source`, `tag`).
- https://docs.gitlab.com/api/branches/#get-single-repository-branch (`protected`).
