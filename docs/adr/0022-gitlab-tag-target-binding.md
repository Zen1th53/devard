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
