# Модель данных этапа 0

Все ID UUID. Project ссылается на organization; остальные project-owned записи
содержат проверенную FK-цепочку. Service layer проверяет совпадение проекта всех
ссылок до записи в транзакции; API не принимает organization из payload.

```mermaid
erDiagram
  Organization ||--o{ Project : owns
  Project ||--o{ Membership : owns
  Project ||--o{ SourceSnapshot : owns
  SourceSnapshot ||--o{ ScanRun : owns
  ScanRun ||--o{ ScannerJob : owns
  ScannerJob ||--o{ JobAttempt : owns
  JobAttempt ||--o{ Artifact : owns
  JobAttempt ||--o{ Observation : owns
  Artifact ||--o{ Observation : owns
  Project ||--o{ Finding : owns
  Finding ||--o{ Occurrence : owns
  Observation ||--o{ Occurrence : owns
  SourceSnapshot ||--o{ Occurrence : owns
  Observation ||--o{ Evidence : owns
  Artifact ||--o{ Evidence : owns
  ScanRun ||--o{ OutboxEvent : owns
  Project ||--o{ AuditEvent : owns
```

Snapshot: archive_sha256, artifact key, immutable manifest, created_at.
Run: snapshot, immutable profile/rules hash, status, coverage, timestamps.
Attempt: lease_expires_at, monotonic fencing_token, runner, hard_deadline,
finalize_hash. Unique job/attempt_number, одна активная попытка на job.
Artifact: server-generated key, sha256, bytes, media_type, source_sensitive.
Observation append-only: scanner/version/image digest/rules hash/parser version,
run/job/attempt/snapshot/archive hash, rule/path/coordinates/severity, raw artifact.
Finding: project/rule/path/context fingerprint version; Occurrence связывает
finding, observation и snapshot. Не закрывать отсутствующие findings на этапе 0.

Fingerprint v1 = SHA256 canonical JSON [project UUID, rule ID, normalized POSIX
path, SHA256 normalized matched source context]. Номер строки не включается.
Повторяющиеся одинаковые contexts в файле считаются ambiguous и не сливаются
автоматически; observation сохраняется отдельно. Нормализация v1: CRLF→LF,
strip trailing whitespace каждой строки, без изменения остального кода.
Уникальны observation(attempt,result_index), occurrence(observation),
run(project,idempotency_key), outbox(event_id). Idempotency key bound к actor,
project и canonical payload hash: тот же payload возвращает прежний run,
другой — 409. Индексы project/status/severity, run/job, finding/occurrence.
Большие отчёты в storage, не base64 в БД. Metadata переживают удаление blob.
