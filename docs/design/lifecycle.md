# Состояния и протокол

Машиночитаемый источник: ../../packages/contracts/states.json.
Job в этапе 0 следует attempt, queued до lease; succeeded означает успешное
исполнение, а не отсутствие findings. Coverage: complete/partial/unsupported/error;
clean только при complete и нуле observations. Unsupported не clean, run partial.
Ошибки parser дают failed, валидные partial observations сохраняются как partial.
ZIP gate вычисляется отдельно по static-zip-v1; completed не означает gate pass.

Lease атомарно выбирает queued job (row lock/skip locked), создаёт attempt и
увеличивает fencing token. Heartbeat не продлевает hard_deadline. У новых jobs budget=2: lost lease до
дедлайна допускает один повтор с новым attempt UUID/fence. Hard timeout и
ошибки scanner/parser не повторяются; старые jobs мигрированы с budget=1. Reaper при старте и периодически
сверяет labels и deadline, не доверяет живости runner процесса.

Каждый callback проверяет runner identity, capability, job/attempt/fence и lease.
Finalize атомарно проверяет artifacts/hash/schema и сохраняет observations,
findings/occurrences, terminal state и outbox. Сначала storage quarantine, затем
проверка, затем DB commit; orphan blobs убирает cleanup. Одинаковый finalize hash
у уже завершённого attempt возвращает прежний receipt; другой hash — 409.
Expired/revoked attempt никогда не меняет результат. Cancel отзывает capability и
останавливает runtime; terminal states immutable. Raw stdout не хранить/стримить.

[Бизнес-процессы и конкретные функции](business-logic.md) ·
[Текущая архитектура и planned Temporal](architecture.md).

В Temporal mode новый verified run начинает preparing/blocked. Только
advance_scan activity переводит его в queued; история workflow хранит UUID/status.
Повторная activity не создаёт вторую задачу. Legacy mode сохранён явно.

Агрегация нескольких jobs и правила required/optional: [ADR 0006](../adr/0006-jobs-attempts.md).

## Ручной finding lifecycle

```mermaid
stateDiagram-v2
  [*] --> open
  open --> confirmed
  open --> resolved
  confirmed --> in_progress
  confirmed --> resolved
  in_progress --> confirmed
  in_progress --> resolved
  resolved --> reopened
  reopened --> confirmed
  reopened --> in_progress
  reopened --> resolved
```

Отдельно меняется disposition active/false_positive, в том числе без изменения
статуса. Каждое изменение требует причины и expected_revision; пустые/no-op
решения отклоняются, конкурентный запрос с устаревшей версией получает 409.
Scanner finalize не меняет ручной triage. Ни resolved, ни false_positive сами по
себе не являются разрешением будущего gate; accepted_risk пока не поддерживается.
[ADR 0009](../adr/0009-finding-triage.md).

## Gate

pending → новая оценка после завершения → pass/fail/error; устаревшие результаты
читаются как expired с сохранением evaluated_status. Срок отсчитывается от scan,
не от повторной оценки. Policy требует все четыре complete scanners; ошибки и
partial не пропускаются. API хранит каждую оценку отдельно. Это ZIP-only baseline,
без CI enforcement/waivers/holds. [ADR 0010](../adr/0010-zip-security-gate.md).

## Source import (до ScanRun)

queued → resolving → fetching → processing → completed, либо failed/cancelled.
180s deadline, stale execution после restart — failed/import_interrupted. Completed
означает созданный snapshot + scan run, не завершение scanners и не gate pass.
Cancel/connection revision/actor permissions проверяются до финального commit.
[ADR 0013](../adr/0013-gitlab-source-import.md).

## CI checks

Token: usable until expiry/revoke, issuer permission/account loss or connection
revision change; it never authenticates human/runner endpoints. CICheck pins context
and policy at creation and points to one SourceImport/run. Import statuses remain
queued → resolving → fetching → processing → completed, failed/cancelled terminal.
GET CI status is pending until import/run terminates; then save one gate, return
pass/fail/error/expired. Import failure is error. Repeated polls cannot select a new
run or extend gate TTL; revoked identity or unavailable GitLab returns denial/error.

GitLab source token replacement increments connection revision: in-flight imports
and issued CI identities with the prior revision are invalid. Same-token verify
does not advance revision. Real GitLab revoke/replacement and final pass were
exercised; GitLab outage yields CI 503 instead of returning saved pass. ADR 0016.

## GitLab workload identity

CITrust revision, connection revision, manager rights and enabled state fence imports
and result reads. Signed JWT expiry/running job/current MR source are checked.
Same trust/job/context/JTI is idempotent; another job cannot retrieve its check.
Job retries create new job identities; completed/canceled jobs cannot poll a fresh
pass. Pausing trust fails closed without re-enabling legacy bearer authentication.
Historical gates remain project-readable and replayable. Long-delayed merge freshness
and newly applied hold remain a separate lifecycle boundary. ADR 0017.


## Merge admission / Security Hold — 2026-11-19

MergeAttempt: pending -> rejected or armed (durable before PUT); armed -> merged/rejected/unknown; pending/armed/unknown reconcile to merged only with matching real GitLab state and hook receipt, or to rejected for expired permit-free open attempts. A consumed but unresolved permit remains blocked. Hold: active until explicit reasoned release or expiry. Create/release changes the project security revision permanently; expiry/release does not revive earlier PASS. Locks order admission; no retroactive rollback of an already admitted GitLab ref write. ADR 0018.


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
