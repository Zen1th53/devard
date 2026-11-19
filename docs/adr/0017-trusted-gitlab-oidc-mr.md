# ADR 0017 — Trusted GitLab CI, signed job identity and detached MR gate

Accepted for the bounded behavior below, 2026-11-18 local / 2026-11-19 UTC.
Real acceptance target: GitLab CE 19.5.6 and its Docker Runner.

## Decision

Move the entire CI definition into a separate security-controlled GitLab project,
pin its top-level file to a full commit SHA through `ci_config_path`. Generate a
self-contained file with `integrations/gitlab/trusted_config.py`: immutable Python
image digest, one mandatory `appsec_gate`, literal reviewed client embedded in the
trusted definition, `python3 -I`, no source checkout (`GIT_STRATEGY=none`). The job
cannot execute a replacement client, import a project-owned Python module or use a
project-owned `.gitlab-ci.yml`. No includes or mutable remote client downloads.
Project code is fetched separately by the existing isolated AppSec source worker.

The security project must be readable by pipeline users and writable only by trusted
administrators; the stand uses a public policy project without secrets. Source
project Developers cannot edit its contents or project CI settings/variables.
GitLab project settings require successful pipelines, disallow skipped pipelines,
and set pipeline-variable override role to `no_one_allowed`. Setting changes are
checked server-side for every job request and during source import. A read-only
`read_api` + `read_repository` credential needs Maintainer metadata access because
GitLab omits the override-role field for Developer credentials. No write API scope
is used for AppSec source/identity validation.

## OIDC authentication

A configured CITrust binds one RepositoryConnection/revision, responsible AppSec
manager, full pinned external config path, permitted GitLab Runner IDs, activation
time and trust revision. Session+CSRF administration is exposed in Scanning → GitLab.
Pausing trust is permitted during GitLab outage and never restores bearer fallback.
Any CITrust record disables the weaker legacy service-token path for that connection;
new legacy-token issue is also denied. Existing projects without trust retain their
explicit legacy push-only integration.

The trusted job requests `APPSEC_OIDC_TOKEN` with audience
`urn:appsec:ci:<platform-project-UUID>`. The separate project-scoped CI endpoints
accept GitLab ID tokens only. They verify RS256 against bounded, no-redirect JWKS
from the **configured instance origin**, not token-supplied URLs. Header `jku`/`x5u`
are rejected. Check issuer, audience, exp/nbf/iat, lifetime <=30 minutes, signed
project/job-project IDs, branch/ref-path, SHA, pipeline source, job and runner IDs.
No ID token is persisted or put in artifacts/logs. Capture only safe identity fields
and SHA256(jti). JWKS cache TTL 30s, one refresh on signature/key failure.

GitLab API independently verifies the actual pipeline and running mandatory job,
`allow_failure=false`, source commit, allowed runner and current trusted settings.
Reject pipelines older than trust activation. External top-level config gives null
`ci_config_ref_uri`/`ci_config_sha` claims on this GitLab version; those null claims
are not fabricated into provenance. The boundary is pinned external configuration,
trusted settings administrators, activation fence and live job/API validation.
A malicious Maintainer/admin able to change these trusted settings remains outside
the ordinary Developer threat boundary; this is not protection from GitLab admin.

CICheck accepts exactly one identity kind (DB constraint): legacy token or CITrust +
job ID. Unique(trust,job) separates job retries; repeated same job/context/JTI is
idempotent. Save trust revision, safe signed identity, pinned policy and one gate.
Import checks identity/trust/settings/job before fetch and before snapshot/run commit.
Result reads recheck current state, running job and proof expiry; another job cannot
read the old check. Finished jobs cannot use their old identity to retrieve a fresh
pass. Gate inputs include context/identity; static-gitlab-oidc-v1 validates and replays
them. Saved historical gates remain readable with project permissions.

## MR scope

Protected branch push remains supported. Add detached merge-request pipelines inside
the connected project. Verify MR membership of the pipeline, current source SHA,
source and target project IDs, source/target refs within approved scope, open MR and
protected target branch. GitLab pipeline SHA must equal current MR source SHA.
Reject forks, tags, merged-results and merge trains; no synthetic merge analysis is
claimed. New source SHA requires a new pipeline/check. Scanner source origin remains
the actual immutable source commit/tree. All four scanners and existing gate criteria
remain mandatory; job cannot choose a weaker policy/profile.

## Real acceptance

Evidence: `.local/evidence/gitlab-oidc.json`, real server/scanners, no JWT plaintext.

- Pipeline 40: delete job, replace client with exit 0, add a shadow Python module.
  Trusted job still ran; unsafe source gave gate fail / failed pipeline.
- Pipeline 41: fix source with malicious project CI/client still present → pass.
- MR !3: pipeline 42 unsafe source → fail; actual merge HTTP 405. New SHA pipeline
  43 → pass; merge HTTP 200. Same-project detached context captured in gate.
- Authenticated Developer: CI settings, trusted policy write, project variable write
  rejected 403; pipeline variable override rejected 400. Temporary PAT revoked.
- `[ci skip]` MR !4: pipeline 46 skipped; merge HTTP 405. MR closed, probe branch removed.
- Clean project files restored. Final pipeline 48 passed after legacy AppSec project
  variables/long-lived CI secret were removed; job uses GitLab ID token only.
- Final provenance pipeline 49 passed; eight saved OIDC gates replay identically.
  New snapshots include the pinned config path; UI shows trust and exact job/pipeline/MR.

Integration tests cover forged/expired/wrong-audience/issuer/project/ref tokens,
settings changes, wrong runner/job, replay/downgrade, CSRF/roles, pause during outage,
source revision changes and pure gate identity validation. Client tests include MR
context, project-scoped URLs, no proof leakage and finite fail-closed polling.

## Remaining boundaries

GitLab retains a successful pipeline status after the job ends. This integration
checks freshness during the job; it does **not** perform a fresh AppSec call atomically
at every later merge. Gate expiry, new hold or policy revocation after a green job
therefore needs a merge broker/live required check with controlled merge permissions.
Do not claim full release/hold enforcement or freshness for a delayed merge.
Source-only detached MR checks do not prove the synthetic merged tree is safe.
Fork/merged-result/train support, ASOC scanner-runner identities/revocation, hold,
release control and independent full MVP acceptance remain separate work.

Primary contracts consulted:
- https://docs.gitlab.com/ci/secrets/id_token_authentication/
- https://docs.gitlab.com/ci/pipelines/settings/
- https://docs.gitlab.com/api/projects/
