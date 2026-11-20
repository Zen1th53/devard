# Operator deployment, backup/restore and health

These commands operate on explicit private configuration and dedicated restore
targets. They do not publish the local development stand. See ADR0023 for scope.

## Deployment preflight

Copy `infra/ops/deployment.example.json` into an operator-only mode0600 location.
Provide actual stable DNS/HTTPS origins, a dedicated OIDC client/callback, private
secret-store file mounts, Postgres CA/TLS, S3, separate GitLab source/merge configs,
Temporal namespace and pinned scanner profile references. Do not replace missing
production data with loopback/dev URLs.

```sh
.venv/bin/python -m infra.ops.preflight --config /private/appsec-deployment.json \
  --write-env /private/appsec-runtime.json --caddyfile /private/Caddyfile
# Only after an operator deploys valid DNS/TLS/SSO and ingress:
.venv/bin/python -m infra.ops.preflight --config /private/appsec-deployment.json --probe
```

Validation without `--probe` checks files/configuration only. The generated runtime
JSON contains secrets and is0600; it belongs to the control plane, never a runner,
Git repository or static document root. The generated ingress overwrites proxy
scheme and the backend remains loopback-only. Do not trust proxy headers directly
from an untrusted client. Corporate client registration and real login/logout/role
acceptance are separate from OIDC discovery. Temporal currently needs a trusted
private service network; mTLS/HA are not implemented by this renderer.

## Consistent backup

Current local server bundle lacks dump clients. Install pinned official clients:

```sh
.venv/bin/python infra/dev/install_backup_tools.py
.venv/bin/python -m infra.ops.backup create \
  --backup .local/backups/backup-UNIQUE-ID
```

Output directory must not exist. Backup includes a read-only exported-snapshot DB
dump and every DB-referenced immutable source/report object with checked hashes.
Only the final `manifest.json` marks completion. Files contain source/security data;
store encrypted/access-controlled off-host copies and verify their integrity.
Do not delete source objects or rotate protected config files during the operation.

Back up the matching secret-store snapshot separately. This bundle records secret
metadata, not recoverable plaintext keys. Losing/changing the Gitleaks fingerprint
key changes identity; losing the Django signing key invalidates signed data/sessions.
Restoring a DB and then generating fresh secrets is not equivalent recovery.

## Isolated restore drill

```sh
.venv/bin/python -m infra.dev.restore_drill \
  --backup .local/backups/backup-UNIQUE-ID
```

Uses existing pinned SeaweedFS binary on dedicated loopback ports9433/8182/8989/8433,
an independent private directory and fresh credentials. It never restarts live S3.
The target PostgreSQL name and bucket are generated in restricted restore namespaces.
On success it compares table counts, references, every object byte/hash and every
saved gate replay, then removes the target DB/bucket and stops the temporary S3.
Safe acceptance evidence is written to `.local/evidence/backup-restore.json`.
The source stand remains available for ordinary immutable writes during snapshot.

Explicit isolated restore into an operator-provisioned S3 endpoint:

```sh
.venv/bin/python -m infra.ops.backup restore --backup /private/backup-ID \
  --target-db appsec_restore_review --target-bucket appsec-restore-review \
  --target-s3-env /private/restore-s3-env.json
```

The target S3 env file contains APPSEC_S3_ENDPOINT/ACCESS_KEY/SECRET_KEY and optional
explicit local HTTP flag, and must be0600. Omit it only when a separate bucket on the
configured source service is intentional and enough capacity is available. Existing
target DB/bucket and live resource names are rejected. An interrupted ordinary
restore is not retried into an existing target; inspect recorded target metadata
and clean up only the known isolated resources before a new attempt.

The actual local drill verified55tables/315objects/41gate replays. It also found
that live Seaweed had8/8volume slots and could not allocate a new collection; a
source backup succeeding does not prove restore capacity. Dedicated target fixed
that without changing the live object service.

Do not connect production workers/workflows to the restored DB until verifying
matching secrets, identity scopes, source settings and scheduler/Temporal history.
A real cutover additionally needs maintenance/traffic routing, RPO/RTO measurement,
Temporal persistence recovery and explicit hook/credential distribution checks.

## Read-only metrics

```sh
.venv/bin/python -m infra.ops.metrics --output .local/metrics/appsec.prom
```

Returns nonzero on dependency degradation and writes a private aggregate Prometheus
textfile. Schedule it through the operator's protected collector and alert on stale
`appsec_metrics_generated_timestamp_seconds`, failed dependencies, unknown merge
attempts, growing queue age, pending dispatch and absent recently-seen runners.
Temporal metric is TCP reachability only. Counters, tracing, dashboards and on-call
routing need the actual monitoring stack; this script does not invent them.

The protected-file inventory also covers operator DAST bindings, its runner
identity and local fixture token, GitLab issue credentials, and optional Trivy
runner identity/environment when present. These are metadata references only.
For another deployment, retain the matching off-host worker secret-store versions;
local worker files are not implicitly recoverable from DB token hashes. Pinned
images and immutable Grype/Trivy databases remain separate retained runtime assets;
this backup verifies historical gate replay, not a byte-for-byte rebuild of old
scanner images/databases from the bundle alone.

## Quarantine restored authority before any activation

A consistent backup can predate a revocation. Historical PASS, approved waivers,
worker tokens and CI credentials in a restored database must therefore not become
live merely because their recorded bytes were recovered correctly. Keep the
restored database disconnected from API traffic, workers, hooks and Temporal.
After the byte and immutable replay checks, explicitly quarantine isolated restore
state:

```sh
.venv/bin/python -m infra.dev.restore_drill \
  --backup .local/backups/backup-UNIQUE-ID --quarantine-activation
```

The drill first verifies original table counts, artifact bytes and saved gate
replays, then increments all project security revisions, disables CI trust, merge
brokers and issue trackers, revokes CI/runner credentials and requested/approved
waivers, removes target approval/auth bindings, clears sessions and cancels
nonterminal static/dynamic work. Undelivered outbox dispatch is retired; no work
is automatically replayed. It asserts zero remaining active authority/work and
zero PASS with a current security revision, and verifies that historical gate
rows themselves have not changed. Evidence includes both phases before cleanup.

For an isolated restore retained for operator inspection, either pass
`--quarantine-activation` to `infra.ops.backup restore`, or invoke explicitly:

```sh
.venv/bin/python -m infra.ops.restore_quarantine \
  --target-db appsec_restore_review \
  --evidence /private/restore-review-quarantine.json
```

The helper refuses the configured source database, all non-`appsec_restore_*`
names and a connection whose actual database differs from the named target. It
never changes source storage or live worker files. Do not use database renaming
to bypass this boundary. Retain quarantine evidence with the restore manifest.

Reactivation requires trusted reprovisioning and rotation of CI, runner and
external-service credentials; fresh independent DAST approval/auth bindings;
review of waivers, source bindings and RBAC/SSO; new analysis and gate evaluation;
and a separate scheduler/Temporal recovery plan. Historical gate bytes remain
available for audit but cannot supply a current PASS after the epoch fence. Actual
production cutover, traffic routing and post-backup identity changes still require
operator reconciliation outside this isolated drill.

Local regression for nonempty cancellation and waiver branches:

```sh
.venv/bin/python tests/e2e/restore_activation.py \
  --backup .local/backups/backup-UNIQUE-ID
```

This restores the checked dump into another temporary PostgreSQL database, then
sets synthetic active work and an approved waiver only in that database. It
asserts that quarantine cancels/revokes every branch and removes the temporary
database. Its separate `restore-quarantine-regression.json` evidence is not the
original artifact-byte/historical-replay proof; synthetic states are identified.

Quarantine also deactivates **every restored human user** (`is_active=false`).
Memberships stay intact for historical review; clearing sessions alone would let
an SSO login resurrect an Owner or SecurityApprover grant revoked after backup.
The isolated regression proves a fixture password authenticates before quarantine
and the same credentials fail Django authentication afterward. Production
reactivation requires a fresh trusted operator bootstrap outside the restored
identity database, reconciliation against current human/SSO authority, and explicit
out-of-band reactivation of only reviewed accounts. Do not mass-enable restored
users or assume a newly issued service credential repairs stale human grants.

## Pilot workload and recovery measurements

Run the opt-in benchmark with a local PostgreSQL role permitted to create test databases.

    POSTGRES_DB=appsec_pilot_load .venv/bin/python -m pytest -qs tests/e2e/pilot_load.py

Pytest creates a dedicated ephemeral database. The test checks its actual name
before seeding 50 projects, 100 users, 100,000 findings and 1,000,000 linked
observations. It starts Uvicorn on an ephemeral loopback port, registers and
leases a job in each of ten projects, serves 100 authenticated sessions, and
forces loss of one active lease. The replacement claims exactly one higher
generation and a heartbeat from the previous generation is refused. Twenty SSE
measurements each start just after an idle poll and end on receipt of the exact
committed event. The test writes sample counts, host and measured HTTP latencies
to .local/evidence/pilot-load.json.

On the local arm64 macOS host (14 logical CPUs, 36 GiB RAM) p95 was 126 ms for
the portfolio, 106 ms for the findings list and 81 ms for finding detail. The
slowest run registration took 61 ms and SSE p95 was 1.05 s. These numbers cover
the control plane at ten concurrent HTTP requests, using synthetic scanner
metadata and real job leases. Measure container CPU/memory, runner capacity,
real repositories, OIDC and ingress latency again on the target pilot host.

The drill records recovery-point age at drill start, measured from the exported
Postgres transaction, and elapsed time for isolated database/object restore,
integrity checks, quarantine (when selected) and target cleanup.
Older manifests report an unknown snapshot age. A fresh local drill measured
17.13 s of recovery-point age and 13.62 s for 57 tables, 368 objects and 55 gate
replays. Production RTO also includes identity/Temporal recovery, authority
review, credential reprovisioning and traffic cutover.

The supplied systemd units under infra/ops/systemd schedule a recovery point
every 12 hours UTC. Provision the appsec service account, its mode-0600 runtime
configuration, pg_dump binaries matching the server, and an encrypted backup
destination at /var/backups/appsec writable by that account. Install the units
and enable the timer after rendering the deployment config. Each invocation
creates a unique bundle, and a manifest marks completion. Monitor timer failures
and the age of the latest completed snapshot. Provision off-host replication and
a separately protected credential backup before relying on this schedule.

Optional Trivy deployment requires scanner_profiles.trivy and a nonempty
trivy_project_ids array of explicit project UUIDs together. Operator Jira
bindings use service_secret_files.jira_config and SonarQube bindings use
service_secret_files.sonar_config. The backup manifest inventories both
credential files by digest and size.

For operator acceptance, check the API /health/ready endpoint and run
python -m infra.ops.metrics with the deployment environment. Check the named
artifact_store, postgres and temporal_tcp dependency statuses. The local pilot
found a stopped SeaweedFS listener when the earlier DB-only readiness endpoint
still returned HTTP 200. Starting infra/dev/serve_storage.py with the existing
private directory and credentials restored the signed bucket check.


## Offline runner burst

With an idle local pilot queue, run:

    .venv/bin/python tests/e2e/runner_burst.py

The local VM reported 4 logical CPUs and 3,999,156 KiB memory. The existing
registered rootless worker processed three manual preliminary Semgrep 1.145.0
jobs, using its pinned local image, network disabled, one CPU, 1 GiB of memory
and a 128 PID limit per container. Each job received the same ZIP (1742
bytes, 12 small Python files, 564 source bytes total).
All three finished on their first attempt with complete scanner coverage.

| Job | Creation to lease | Lease to persisted completion |
| --- | ---: | ---: |
| 1 | 1.763 s | 3.722 s |
| 2 | 10.013 s | 3.613 s |
| 3 | 18.128 s | 3.576 s |

Total time from first submission to last completion was 21.71 s, or
8.29 completions/minute over this batch. The latter includes dispatch,
polling, container startup, I/O and finalization. The tiny fixture and one worker
do not predict throughput on production repositories or a mixed scanner pool.
Per-job timestamps and the image digest are in .local/evidence/runner-burst.json.

For an approved internal TLS health target, bind `https://appsec-target:8443`
to its single-target network and place the public trust anchor in `tls_ca_pem`
in the operator DAST configuration. Choose the ZAP health check in Scanning.
A CA change invalidates the binding proof. Provision a target certificate with
the DNS subject alternative name `appsec-target`. The worker uses TLS 1.2 or
later and requires certificate and hostname verification.
