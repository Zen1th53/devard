# ADR 0023 — Operator preflight, metrics and verified isolated restore

2026-11-19. This delivers concrete local/operator tools, not a public production
rollout or an HA/DR acceptance claim for an unknown corporate environment.

## Configuration and transport

infra/ops/preflight.py validates an owner-only deployment manifest using stable
HTTPS DNS origins, secure cookies, independent SSO client/issuer/callback, disabled
legacy runner bootstrap, Postgres verify-full TLS with CA reference, HTTPS S3 and
GitLab, explicit Temporal namespace and all four pinned/reviewed static scanner
profiles. Grype database digest/provenance must be current within72h. Secret values
are read only from owner-only file references, never printed or placed in a public
manifest. Optional output is an owner-only runtime JSON, independent source/merge
credential file references and a Caddy ingress file. It does not start/publish any
service. --probe explicitly validates deployed HTTPS readiness and OIDC discovery;
configuration-only success never asserts network reachability or corporate SSO
client registration. Existing local HTTP endpoints intentionally fail this
production manifest validation.

The ingress overwrites X-Forwarded-Proto, serves built static assets and proxies
API/health to loopback. Trusted-proxy handling must be enabled only behind that
operator-controlled ingress. PGSSLMODE/PGSSLROOTCERT are consumed by libpq. Temporal
transport currently relies on a trusted private service network; no application
mTLS or arbitrary corporate network/issuer is claimed tested here. Deployment needs
operator-provided stable DNS, valid certificates, IdP client setup, network policy,
secret-store mounts, capacity planning and managed GitLab hook rollout.

## Backup consistency

infra/ops/backup.py exports a repeatable-read, read-only PostgreSQL snapshot and
uses pg_dump's same exported snapshot. The manifest records public-table counts,
custom dump SHA256, immutable DB-referenced snapshot/report keys and hashes, and
matching protected config/secret-file metadata. Copy every referenced object through
the storage port and independently verify its expected SHA256 before completing
the manifest. Partial backup without a completed manifest cannot be restored.

Immutable object references plus no retention deletion during the operation are
assumptions. Operational credential-file changes during backup invalidate it and
require retry. The backup contains DB/source/report content and must remain private
and be stored in encrypted, access-controlled backup storage by the operator.
Secrets are **not** copied in plaintext into this bundle: matching secret-store
versions, especially Django signing and Gitleaks fingerprint keys, must be backed
up separately and supplied before a real restore/cutover. Secret metadata alone
cannot recover a lost secret. A changed secret snapshot is rejected, never silently
replaced with generated keys. Artifact authentication/backup signing and secret
vault version orchestration are operator responsibilities, not provided by a
checksum manifest.

PostgreSQL17.7 client source is pinned to the official archive SHA256 and built
locally under .local by infra/dev/install_backup_tools.py; no system/global install.
Client/server compatibility is verified by the actual dump/restore operation.

## Restore safety and drill

Restore requires a fresh database named appsec_restore_* and fresh S3 bucket named
appsec-restore-*. It rejects the live database/bucket, existing targets, malformed
artifact keys, symlink/object traversal and checksum mismatch. Independently
configured target S3 is supported. Restore dump and objects, compare table counts,
object references and every object byte/hash, and replay every immutable gate.
A drill deletes only its verified temporary DB/bucket after success. A failed
ordinary restore leaves isolated targets for diagnosis and records target metadata;
it never retries a merge or invokes scanner workers/workflows against restored data.
A real cutover requires quiescing writes, disabling workers until scope/secrets and
scheduler recovery are validated, updating application config and separate RPO/RTO
and Temporal-history recovery decisions.

Actual acceptance restored55tables and315immutableobjects, replayed41gates, and
matched secret metadata. The temporary DB/bucket were removed and independent
loopback-only SeaweedFS target service stopped. Evidence:
.local/evidence/backup-restore.json. No live DB/bucket mutation or storage restart.

The drill exposed the live Seaweed node's real8/8volume-slot capacity limit: a new
collection could not accept writes. That failed isolated target was cleaned up.
Instead of changing/restarting live storage, infra/dev/restore_drill.py provisioned
a separate loopback-only target with dedicated ports/directory and private temporary
credentials. This is why capacity/recovery must be tested, not inferred from a
successful source backup or S3 list-buckets response.

## Observability

infra/ops/metrics.py emits aggregate safe JSON and an optional private Prometheus
textfile: DB/artifact-store reachability, Temporal TCP reachability, static run/job
queue, oldest queued age, recently seen/nonrevoked runners, Holds, unknown merges,
failed imports, pending Temporal run-created dispatch events and expiring gates.
No source, finding text, project/user IDs, credential values or endpoint URLs are
labels. Temporal TCP reachability does not prove a healthy worker or completed
workflow. This is a gauge collector, not request tracing or long-term monitoring.
Operators must schedule collection, alert on stale textfiles/dependency failures,
unknown merge outcomes, growing queue age and no eligible active workers, and supply
protected scraping, retention and on-call routing.

Unit coverage checks unsafe production settings/URLs, secret-file permissions,
private config output, malformed/tampered backup keys and aggregate metric output.
The real restore drill is the evidence for actual PostgreSQL and S3 recovery.

The explicit restore activation quarantine is restricted to isolated restore
namespaces and runs after integrity/replay verification. It invalidates restored
execution and authorization state while preserving immutable gate rows. This
prevents a successful restore drill from implying that pre-backup credentials,
waivers or PASS decisions are safe for activation after later revocations.
