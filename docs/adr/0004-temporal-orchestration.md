# ADR 0004: Temporal control of scan admission and recovery

2026-11-16. Implemented first single-scanner workflow slice; runner identity and
multi-job retries remain separate work. Python SDK 1.36.1 is locked in uv.lock;
local CLI 1.10.1 (server 1.32.2) is SHA256-verified by install_temporal.py.

A run created with APPSEC_ORCHESTRATION=temporal starts preparing with a blocked
job. Its transactional run.created outbox record is delivered to workflow
scan-<run UUID>. Only advance_scan activity admits it to the runner queue.
The activity locks the run; repeated activation emits no second queued event.
Dispatcher acknowledges after StartWorkflow succeeds or rejects the existing ID;
REJECT_DUPLICATE prevents restart after workflow completion as well. Dispatch
failure retains the outbox row. No DB transaction spans a Temporal network call.

Workflow payload is the run UUID; activity outputs are statuses. Source, report,
OAuth/capability/credential tokens do not enter workflow history. DB I/O runs in
sync activities, not deterministic workflow code. Timers poll every 5 seconds;
continue-as-new every 100 iterations bounds history. Retry applies to idempotent
DB activities, not scanner execution. A scanner failure is a terminal business
result, not an automatic scanner retry. Cancellation remains authoritative in DB,
observed on the next activity; there is no public Temporal terminate endpoint.

Runner leases/heartbeat/fences/runtime timeout and atomic finalize remain the
execution protocol. PostgreSQL is the business source of truth; Temporal history
owns orchestration progress. Temporal outage before admission leaves preparing;
already admitted work can finish with DB/runner safeguards. Existing legacy runs
are preserved, not silently converted. Explicit legacy mode remains available for
migration/tests, with its old expiry scheduler; the active local config is temporal.

Local dev server binds loopback and persists history.sqlite in .local/temporal.
This is not the production Temporal storage/deployment design. UI :8233 has no
application RBAC: it must remain loopback development tooling.

Validation: 26 PostgreSQL integration tests, 21 unit tests, schema/generated/Ruff;
real OIDC browser ZIP→Temporal→Linux Semgrep→finding; temporal_recovery.py stops
runner, restarts worker and Temporal, replays history, redelivers an acknowledged
outbox event, and creates a second run during outage. Both complete with one
attempt/observation each. Evidence: .local/evidence/temporal-recovery.json.
Final independent review of the full MVP remains outstanding.

References: https://docs.temporal.io/develop/python and
https://python.temporal.io/temporalio.client.Client.html.
