# ADR 0016 — Real local GitLab CE acceptance and credential rotation fence

Accepted 2026-11-18 local time. Local Docker GitLab **CE 19.5.6**, native ARM64,
Docker 29.5.2 in a separate Colima profile. This is an actual GitLab server and
GitLab Docker executor, not the protocol fixture of ADR 0013–0015.

## Deployment

`infra/dev/gitlab/compose.yaml`: persistent named volumes, loopback:8929, GitLab,
separate Runner manager. Official image manifests and every OCI blob verified by
SHA256; immutable refs saved privately. Host-side OCI loader supports persistent
range cache because VM registry transfer stalled. No global Docker context change,
no scanner VM replacement, no mount of host project secrets into CI jobs.

Local HTTP opt-ins are restricted to loopback. GitLab source access uses a
project-bound read_api/read_repository token; bootstrap admin token stays outside
AppSec source/runner profiles. CI job receives a separate masked/protected AppSec
service token. The Docker Runner manager has the VM Docker socket; job containers
have no socket and are not privileged. Guest host-network mode plus loopback SSH
forwarding is local acceptance infrastructure, not a production network design.

Runbook: [GitLab Self-Managed](../runbooks/gitlab-selfhosted.md).

## Actual checks

- Connection and one-time CI-token issue through AppSec UI against real GitLab.
- Push pipeline 2: four real scanners, exact source/pipeline binding, gate fail,
  GitLab job/pipeline failed. Fix commit pipeline 3: four real scanners, gate pass,
  GitLab job/pipeline success.
- Wrong SHA, project, instance, MR context and supplied policy: HTTP 400.
- Exact repeated context: same check/gate. CI revoke: HTTP 401.
- Real GitLab source credential revoke: HTTP 503 on CI result, no stale pass.
- Rotation of source credential: old CI token HTTP 401; replacement identity and
  final real push pipeline 10: pass.
- Restart GitLab container and AppSec control plane: Git repository/SHA, successful
  pipeline and identical gate/policy/context preserved. During GitLab outage: 503.
- GitLab pipeline and AppSec source/gate/source links inspected in browser.

Evidence with IDs, hashes, image refs and restart time:
`.local/evidence/gitlab-selfhosted.json`; no credential values in evidence.

## Fixed finding: credential rotation did not advance revision

UI credentials use a stable private reference `ui-project-<UUID>`. Previously,
replacing only its token left RepositoryConnection.revision unchanged because the
comparison considered public metadata/reference but not backing credential value.
Old CI identities therefore resumed working with the replacement GitLab token.
Now a changed token increments revision under the same file/project locks and
transaction/rollback protection as credential provisioning. Re-verifying the same
token remains idempotent. A regression test covers both cases; real GitLab
revocation → replacement → CI denial → new CI identity → pass was repeated.
No schema migration or token plaintext in the database was introduced.

## Open finding: pipeline success does not make AppSec mandatory

In the isolated acceptance project, replace `.gitlab-ci.yml` with a benign job,
remove AppSec job and introduce unsafe code. Actual pipeline 7 succeeded without
AppSec. Merge request 2 merged with HTTP 200 despite
only_allow_merge_if_pipeline_succeeds=true and allow_failure:false in the removed
job. The repository was restored; final pipeline 10 passed the approved AppSec job.

Thus local source/CI correctness is accepted for protected-push behavior, but
**mandatory merge/release enforcement is not accepted**. `allow_failure:false`
only controls an existing job. A trusted, protected CI configuration/client,
variable restrictions, workload identity and explicit MR/release semantics are
still required. Maintainer/admin control of project settings is a separate trust
boundary. OIDC exchange, MR/tag/fork support, per-runner identity/revocation,
manual hold and independent integrated MVP review remain open. These are not
silently treated as successful acceptance checks.
