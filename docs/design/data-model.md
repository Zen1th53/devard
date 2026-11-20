# Текущая модель данных

Domain Entity ID — UUID; Django User и memberships имеют integer ID.
Project ссылается на organization/group; остальные project-owned записи
содержат проверенную FK-цепочку. Service layer проверяет совпадение проекта всех
ссылок до записи в транзакции; Create-project API принимает organization_id, но проверяет namespace authority.

```mermaid
erDiagram
  User ||--o{ ExternalIdentity : binds
  User ||--o{ OrganizationMembership : has
  User ||--o{ GroupMembership : has
  User ||--o{ Membership : has
  Organization ||--o{ OrganizationMembership : owns
  Organization ||--o{ Group : owns
  Group o|--o{ Group : parent
  Group o|--o{ Project : contains
  Group ||--o{ GroupMembership : owns
  Group ||--o{ GroupAccessEvent : audits
  Organization ||--o{ Project : owns
  Project ||--o{ Membership : owns
  Project ||--o{ SourceSnapshot : owns
  Project ||--o| RepositoryConnection : connects
  RepositoryConnection ||--o{ SourceImport : imports
  SourceImport o|--o| ScanRun : creates
  SourceSnapshot ||--o{ ScanRun : owns
  ScanRun ||--o{ ScannerJob : owns
  ScannerJob ||--o{ JobAttempt : owns
  ScannerJob o|--o{ ScannerJob : depends_on
  ScannerJob ||--o| SBOM : produces
  Artifact ||--o| SBOM : contains
  SBOM ||--o{ SBOMComponent : contains
  JobAttempt ||--o{ Artifact : owns
  JobAttempt ||--o{ Observation : owns
  Artifact ||--o{ Observation : owns
  Project ||--o{ Finding : owns
  Finding ||--o{ TriageDecision : decisions
  User ||--o{ TriageDecision : author
  Finding ||--o{ Occurrence : owns
  Observation ||--o{ Occurrence : owns
  SourceSnapshot ||--o{ Occurrence : owns
  Observation ||--o{ Evidence : owns
  ScanRun ||--o{ OutboxEvent : owns
  ScanRun ||--o{ GateEvaluation : evaluations
  PolicyVersion ||--o{ GateEvaluation : governs
  User ||--o{ GateEvaluation : evaluates
  Project ||--o{ AuditEvent : owns
```

Snapshot: archive_sha256, artifact key, immutable manifest, created_at.
Run: snapshot, immutable profile/rules hash, orchestration (legacy/temporal),
status, coverage, timestamps.
Attempt: lease_expires_at, monotonic fencing_token, runner, hard_deadline,
finalize_hash. attempt_number unique per job; не более одной active generation, budget 1..2.
Job хранит собственный frozen profile, coverage, required и max_attempts.
Новые jobs допускают один повтор lost lease; исторические остаются budget=1.
Artifact: server-generated key, sha256, size, source_sensitive; media_type отдельным полем пока не хранится.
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

Связи соответствуют `apps/api/core/models.py`, migrations 0001–0016.
[Архитектура и развитие](architecture.md) · [Бизнес-логика](business-logic.md).

SBOM сохраняет spec version, coverage/warnings, artifact и provenance; components
хранят ref/name/version/purl/licenses. Grype job ссылается на Syft job и принятый
artifact. API/runner связывают его с SHA256; SQL DB snapshot фиксируется в profile.

Finding хранит status, disposition (active/false_positive) и triage_revision.
TriageDecision хранит автора, причину, предыдущие/новые значения и revision;
unique(finding, revision). Изменение и AuditEvent атомарны. API не предоставляет
редактирование/удаление истории; это не криптографическая защита от администратора БД.

Observation.severity фиксируется parser при finalize. Старые observations имеют
unknown и требуют нового анализа для gate. PolicyVersion хранит JSON + SHA256;
GateEvaluation — inputs/hash, actor/time, status/reasons и expires_at.

Project.technology_stack и team_name — объявленные метаданные до 200 символов,
не RBAC bindings. Старые значения пусты; team label не является Group membership.

SourceSnapshot.origin: ZIP либо frozen GitLab instance/project/ref/commit/tree identity.
RepositoryConnection хранит secret_ref и revision, не token; SourceImport — actor,
ref/expected SHA, captured revision, idempotency, deadline/status/diagnostic и run.

Migration 0015 adds CIToken (project/connection/revision, issuer, name, SHA256 only,
expiry/revocation) and CICheck (token, unique token/pipeline, captured context,
SourceImport, pinned PolicyVersion, saved GateEvaluation). No bearer plaintext is
stored. CI gate inputs include exact instance/project/ref/SHA/pipeline/source;
interactive ZIP/GitLab imports keep their existing source identity semantics.

Credential rotation now advances RepositoryConnection.revision even when the private
reference and public metadata stay identical; same-token verification is idempotent.
CI/source-import revision fences invalidate old identities after token replacement.
No new migration; source secrets remain exclusively in private backing. ADR 0016.

Migration 0016 adds CITrust (connection revision, manager, pinned external config path,
allowed GitLab Runner IDs, enabled/revision/activation), and a second CICheck identity
variant. DB enforces exactly one of token or trust+job; unique(trust,job). CICheck
retains trust revision and safe signed identity, including a hash of JTI, never JWT
plaintext. New job snapshots also capture the pinned config path so later trust edits
do not rewrite provenance. Policy/run/source/gate bindings remain immutable. ADR 0017.


## Merge admission / Security Hold — 2026-11-19

Migration 0017: Project.security_revision; SecurityHold(project, optional MR IID, reason, expiry, creator/releaser and release reason/time); MergeBroker(connection revision, responsible manager, private secret ref, target, enabled/revision); MergeAttempt(actor, source SHA, idempotency key/payload hash, captured authorization, deadline, nonce hash, status/code, gate and independently committed hook receipt SHA/time). Unique(project,idempotency_key). Tokens/HMAC keys are not DB fields or public DTOs. Historical gate inputs capture Hold snapshots/revision. ADR 0018.


## Интеграционный проход 2026-11-20 — актуальный срез

Реализованы project-scoped runner credentials/revoke, независимые risk waivers,
контекстный lifecycle/корреляция Findings, GitLab issues, protected-tag и target-SHA
CI, локальный approved Nuclei/ZAP DAST с отдельным gate, scoped offline Trivy как
пятый required scanner, preliminary выбор сканеров/исключения без promotion PASS,
backup/isolated restore/quarantine, deployment preflight и operational metrics.
Проверены реальные пятисканерные MR/tag PASS и уязвимый FAIL, настоящие DAST,
source lifecycle, waiver/revoke и восстановление без подмены live DB.

Подробные результаты, evidence и оставшиеся границы:
[delivery-2026-11-20.md](delivery-2026-11-20.md). Полное исходное ТЗ и production
cutover не объявляются завершёнными. Следующие блоки: корпоративное развёртывание,
расширенные GitLab/MR/release semantics, HTTPS/active/guided DAST, лицензируемые
сканеры/Jira/произвольные rulesets и независимая полная эксплуатационная приёмка.
