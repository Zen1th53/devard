# ADR 0006: Multi-job aggregation and bounded lost-lease retry

Run→jobs and job→attempts are now foreign keys. Unique(run,scanner) prevents
accidental duplicate jobs; unique(job,attempt_number) and a partial unique active
attempt constraint prevent multiple live generations. Each job freezes its own
profile, required flag, coverage and max_attempts (1..2). Existing rows are migrated
with their original run profile/coverage and budget=1; new jobs use budget=2.

The live trusted plan still creates ONLY Semgrep. This change supplies the model,
queue and UI foundation for Gitleaks/Syft/Grype; it does not pretend those scanners
are installed or replace them with fake reports. Aggregation tests seed secondary
job states as logic tests, not as real scanner acceptance evidence.

Lease locks the run (SKIP LOCKED), then queued supported job; it may admit another
job while the run is running. Current runner capability remains Semgrep only.
Callbacks use the job profile, attempt UUID and monotonic fence. An expired attempt
cannot heartbeat/upload/finalize even before a replacement is leased. Only natural
lease loss BEFORE hard deadline can requeue once. Parser errors, scanner failures
and hard timeout do not retry. Retry creates a new UUID, report and provenance;
no old artifacts are reused. Reaper ignores terminal generations. Runtime timeout
and startup/periodic orphan reaper remain enforced independently of DB leases.
Systemd TimeoutStopSec=10 bounds shutdown waiting on abandoned conmon children.

All unfinished jobs keep the run nonterminal. After all finish: required failed →
failed/error; required timeout → timed_out/error; all succeeded+complete → completed/
complete; partial/unsupported or optional failure → partial. All unsupported →
partial/unsupported. Empty/no-required plan fails closed. No gate is implemented.
Cancellation stops unfinished work but preserves completed attempt/job history.
New retries can overlap an abandoned container until cleanup/timeout; old callbacks
are fenced and cannot persist results. This is at-most-one accepted generation,
not a claim of exactly-once physical scanner execution.

GET jobs keeps latest `attempt` for compatibility and adds full `attempts`, budget,
required and coverage. RunPage renders all generations and failure explanations.
Contracts and ERD reflect actual cardinalities. Temporal admits all blocked jobs
and keeps polling the aggregate run status; deterministic workflow code is unchanged.

Validation includes concurrent leases, expiry exhaustion, stale callback denial,
no parser retry, required/optional failures, preservation on cancel and API schemas.
Real retry-recovery test uses natural lease expiry and real Semgrep, not synthetic
scanner output. Final independent integrated MVP review remains pending.

Final checks: 40 integration, 23 unit, 6 frontend tests; 6 real browser scenarios.
Natural-expiry retry evidence run ddf500f0-d4ed-441d-b765-4ffc422fdeca; both
generations shown in retry-ui-mobile.png. Temporal restart/replay/redelivery and
S3 snapshot/report hash verification rechecked after migration.
