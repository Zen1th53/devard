# ADR 0022 — Protected tag evidence and detached MR target binding

2026-11-19. Extends the bounded GitLab CE 19.5.6 integration of ADRs 0017/0018.

## Decisions

A detached MR gate now captures the protected target branch's exact current SHA
on the server before creating its CICheck. The CI client accepts only this single
server-added context field, validates it as a full SHA, and pins it for all later
reads. The API, import worker and merge broker reject movement of the captured target.
An old MR gate without target identity cannot authorize a new merge. The source SHA
is still the analyzed artifact: this binding does **not** claim to scan a synthetic
merged tree. A new target SHA requires a new MR job/check even when source is unchanged.

Add OIDC-authenticated **protected tag push** checks. The signed ID token must have
`ref_type=tag`, `ref_path=refs/tags/<approved tag>`, protected-ref claim and push source.
The configured project, actual pipeline's `tag=true`, source/ref/SHA and actual
protected tag object/commit must all match. Job/runner/config activation/revision and
existing scanner/policy/input integrity checks remain mandatory. Record signed ref
kind in safe CIJobIdentity metadata. This prevents a branch-signed token and tag
payload from being confused when branch and tag names or commits coincide.

The approved ref allowlist must explicitly include the tag pattern. The trusted CI
generator includes protected tags before duplicate push/MR suppression, and only
permits detached MR event type. Legacy service bearer remains branch-push-only;
protected tag support cannot be enabled by supplying a legacy CI token.

## Release evidence is not publication authority

`GET /projects/<id>/release-decision?tag=<name>` is a read-only, project-authorized
freshness decision for one exact protected tag. It selects the latest tag pipeline,
never a same-name branch pipeline, then requires current successful trusted job,
matching saved tag check, exact current tag SHA, fresh PASS, current policy/trust/
connection/security revisions and no applicable project Hold.

The response always states `publication_enforced=false`. No endpoint publishes a
release and this decision does not prevent a privileged user from using GitLab's
native release API. GitLab CE does not provide an atomic native release hook analogous
to the managed Git ref hook. A future publication broker needs exclusive publication
authority, durable publication attempts/reconciliation and environment/release policy.
The UI therefore labels this as analysis evidence, not an approval to deploy.

## Unsupported contexts remain fail-closed

Fork MR source/target project mismatch, synthetic merged-result refs and merge trains
are rejected before protected source retrieval or gate pass. The client also rejects
`merged_result`/`merge_train` event types; server validation independently rejects
synthetic `/merge` refs and source SHA substitution. GitLab merged-results/merge trains
are Premium/Ultimate functionality unavailable on the accepted CE stand. No source-SHA
verdict is presented as synthetic-merge verification. Supporting those features on
an eligible installation still requires separate synthetic SHA acquisition, source/
target binding, immutable snapshot provenance and train-change invalidation.

## Verification

Focused tests cover protected/signed tag kind, missing protection, moved tag, branch/
tag confusion, stale release evidence, Hold, missing tag gate, synthetic MR/train
rejection, server-captured target change, client pinning and legacy rejection. These
fixtures isolate state-machine logic; real scanners are exercised separately.

Actual CE acceptance: `.local/evidence/gitlab-tags.json`. The external trusted CI was
regenerated and pinned to a new full commit; source refs were explicitly provisioned
as main/feature/*/v*, then CI trust and merge binding were reauthorized. Detached MR
pipeline 56 passed all four scanners with captured target SHA and merged through
AppSec. Protected tag pipeline 58 used signed tag identity, the exact merge commit,
a separate tag check and all four real scanners. Release evidence returned PASS with
publication enforcement explicitly false. The live worker used enrolled ASOC identity.
The current CI pin and UI provenance evidence were updated in private local evidence.

References:
- https://docs.gitlab.com/ci/pipelines/merge_request_pipelines/
- https://docs.gitlab.com/ci/pipelines/merged_results_pipelines/
- https://docs.gitlab.com/ci/pipelines/merge_trains/
- https://docs.gitlab.com/ci/secrets/id_token_authentication/
- https://docs.gitlab.com/api/tags/
- https://docs.gitlab.com/api/protected_tags/

## Release candidates and retried jobs

For release candidates the UI and API accept optional `expected_sha` and
`expected_pipeline_id`. Compare them with the protected tag and its latest tag
pipeline before accepting evidence. Duplicate or malformed parameters return HTTP
400. A mismatch returns a denied decision with the observed SHA or pipeline ID.
Clients must read the `allowed` field from a successful HTTP response. Decisions
carry `Cache-Control: no-store`.

For both release evidence and merge admission, fetch the pipeline's current jobs
with retries excluded, select the single required successful `appsec_gate`, and
look up the stored check by its precise job ID. An earlier job's saved PASS can no
longer stand in for a retry. Ambiguous jobs and oversized listings deny admission.
GitLab documents the historical-job filtering in the [Jobs API](https://docs.gitlab.com/api/jobs/#list-all-jobs-by-pipeline).

Native release writes still use the project's GitLab permissions, including its
protected-tag creation rules. The accepted CE stand grants creation by role.
Exclusive assignment to a named release bot would need a different authority
configuration. An authoritative publisher would also need a durable transaction
and reconciliation after an uncertain remote response. See [release permissions](https://docs.gitlab.com/user/project/releases/#release-permissions)
and [protected tag permissions](https://docs.gitlab.com/user/project/protected_tags/#configure-protected-tags).

The read-only MR preflight now explains a fork from the target project's MR metadata.
It returns immediately without contacting the source project. For a same-project
MR it verifies the current pipeline's project, source, ref, status and SHA. A
synthetic merge ref produces a dedicated merged-result / merge-train diagnostic.
These modes can share a ref, so the display groups them together. An unrecognized
pipeline receives a separate diagnostic. None of these results enables merge.

## Manual merge-request snapshots

In Scanning → GitLab, select a merge request source or synthetic ref, enter its IID
in the **target project** and the full SHA of the selected ref. Grant the project
credential read access to the target repository and explicitly allow the target
branch and the desired `refs/merge-requests/<iid>/<head|merge|train>` pattern.
A target branch must be protected. The normal source-import endpoint accepts
`mr_iid`, `mr_ref` and `expected_sha` instead of `ref`.

The importer reads metadata through the target project. It captures the source
project, branch and SHA, protected target branch and SHA, and the selected
ref. For a synthetic ref it also requires the current MR head pipeline to be
associated with the same MR, target project, ref and exact synthetic SHA.
The fetcher downloads this named ref only from the verified target repository,
checks FETCH_HEAD against the pinned SHA, exports blobs, and checks the context
again before committing the snapshot. The source project receives no credential.
No checkout, hooks, submodule, LFS filter, project script, fork CI or runner
registration is involved. Both initial analysis and later runs of the same snapshot
are preliminary. No such snapshot can authorize merge/release or resolve absent
findings. A hidden or unavailable synthetic ref produces an import failure.

On local GitLab CE the private fork MR was imported with a short-lived Reporter
project token from the target repo. Both fixture projects had CI disabled. The
target project ID, source project ID, MR IID, tree and commit were independently
checked. The private evidence file is `.local/evidence/gitlab-fork-review.json`.
For merged results and trains the ref binding and stale/ref checks run against Git
and API fixtures. Live train topology and a trusted synthetic merge gate still
require an eligible installation.

## Controlled GitLab release publication

For publication **through ASOC** the explicit `release:publish` project permission
belongs to Maintainer and Owner. The project administrator provisions a dedicated
GitLab project access token with only the `api` scope. Use the least role capable
of creating the protected tag. The publisher needs Developer or Maintainer. Either
its own token or the existing read credential must also be able to inspect the
project access-token record. The source, merge and issue credentials remain
separate. Store the binding in `APPSEC_GITLAB_RELEASE_CONFIG`, default
`.local/gitlab-release.json`, under the API service account with mode 0600:

```json
{
  "bindings": {
    "<ASOC project UUID>": {
      "instance_id": "<existing approved instance ID>",
      "project_id": 7,
      "bot_user_id": 38,
      "token": "<dedicated GitLab project access token>",
      "allowed_tags": ["v*"]
    }
  }
}
```

In Scanning → GitLab, check the protected tag, review the SHA and pipeline ID and
select **Опубликовать**. The broker saves the intent before dispatch, checks current
project-bound publisher identity and role against applicable tag protection, and
re-evaluates the exact tag, SHA, pipeline, Gate ID, expiry and Hold under the
project lock. It sends one native Releases API create request for the existing tag,
omitting the GitLab ref-creation parameter. Release name and description are
generated server-side. On ambiguous outcomes, the UI offers read-only reconciliation
of the expected tag, commit, exact attempt marker and original bot author. A second
idempotency key cannot publish the same pending or published tag. Expiring or rotating
the credential after publication preserves the historical receipt.

Direct GitLab publication remains subject to GitLab authorities. ASOC serializes
local changes to security context at admission. GitLab administrators can change
protected tags or release metadata independently. ASOC verifies the returned commit
and records a conflict if the native release has a different identity. It cannot
make the GitLab Releases API mutation atomic with remote administrative edits.
Directly enforcing native publication system-wide would require a separately
controlled publishing authority on the target GitLab.

Local CE acceptance created one native release on the five-scanner fixture tag and
verified the actual author and SHA. A negative SHA request sent no publication;
an identical approved request returned the same receipt. The test publisher token
was revoked after the run. Evidence is in `.local/evidence/gitlab-release-publisher.json`.

For a dedicated publishing project on Self-Managed, GitLab also checks the
protected tag's creation permission when someone uses the native release UI or
API. Protect all release tag patterns, review overlapping wildcards, and limit the
eligible publisher accounts. On Free, granting Maintainer also grants permission
to other eligible Maintainers and Owners. A project that retains independent
native publishers has a path around ASOC. Restricting those existing roles changes
the project's access model. The local acceptance did not change those roles.
[GitLab release permissions](https://docs.gitlab.com/user/project/releases/#release-permissions)

The local demo can enroll its own project publisher with
`.venv/bin/python infra/dev/gitlab/configure_release_publisher.py`.
The private binding permits `v0.1-five-engine-*` and the project credential
expires after seven days. A repeat invocation verifies the existing binding.
For renewal, replace the expired project credential in the private binding using
the operator procedure above.
