# Бизнес-логика: процессы и код

Текущая реализация включает четыре scanners и ручной triage и ZIP baseline gate.
Пути в таблицах указаны относительно корня репозитория.

## ZIP → scan → сохранённая находка → UI

```mermaid
sequenceDiagram
  actor U as Developer
  participant W as UI
  participant A as API / services
  participant D as PostgreSQL
  participant S as S3
  participant R as Linux runner
  participant C as Semgrep OSS
  U->>W: Выбрать проект и ZIP
  W->>A: Upload snapshot
  A->>A: Права / quarantine / inspect_zip / SHA256
  A->>S: Immutable ZIP
  A->>D: Snapshot + audit
  W->>A: Create run + Idempotency-Key
  A->>D: Run + job + outbox + audit атомарно
  Note over A,D: Без verified profile: pending / blocked
  Note over A,D: Temporal activity: preparing → queued (idempotent)
  R->>A: Lease queued job
  A->>D: Lock / attempt / fencing token / deadline
  R->>A: Input + rules; heartbeat
  R->>C: Isolated scan, no network
  C-->>R: JSON report
  R->>A: Upload report + finalize
  A->>S: Report; проверка hash при finalize
  A->>A: Parse / provenance / fingerprint
  A->>D: Findings + observations + occurrences + evidence + status + outbox
  W->>A: SSE / REST статусы; GET findings
  A-->>W: Разрешённые данные и source-sensitive evidence
```

| Правило / операция | Реализация | Проверка |
|---|---|---|
| Upload size до Django spooling | `apps/api/config/body_limit.py`, `core/uploads.py` | `tests/unit/test_body_limit.py` |
| ZIP traversal/links/duplicates/bombs, manifest | `apps/api/core/archive.py: inspect_zip` | `tests/unit/test_archive.py` |
| Snapshot upload + hash + cleanup + повторная проверка прав | `apps/api/core/services.py: upload_snapshot` | `tests/integration/test_api.py` |
| Run idempotency, snapshot scope, frozen profile, queue | `apps/api/core/services.py: create_run`, `core/profile.py: active_profile` | `tests/integration/test_api.py` |
| Durable workflow / admission / outbox dispatch | `services/orchestrator/workflows.py`, `activities.py`, `__main__.py` | `tests/integration/test_orchestration.py`, `tests/e2e/temporal_recovery.py` |
| Lease, fence, heartbeat, expiry, cancel | `apps/api/core/execution.py: lease/check_live/heartbeat/reap_expired/cancel` | `tests/integration/test_execution.py` |
| Runner callbacks и scoped capability | `apps/api/core/runner_views.py` | execution tests + real recovery E2E |
| Runtime isolation, collection, timeout/reaper | `services/runner/runtime.py`, `services/runner/__main__.py` | `tests/unit/test_runtime.py`, `tests/e2e/runtime_recovery.py` |
| Semgrep report validation и source-derived snippets | `scanners/adapters/semgrep/parser.py: parse`, `languages.py` | `tests/unit/test_semgrep.py` |
| Report storage, dedup/fingerprint, atomic results | `apps/api/core/execution.py: store_report/finalize/sources_for` | `tests/integration/test_execution.py` |
| Local/S3 storage port, immutable keys | `apps/api/core/storage.py: LocalStorage/S3Storage/store` | `tests/unit/test_storage.py`, `infra/dev/verify_s3_run.py` |
| Findings, details, guarded raw download | `apps/api/core/views.py: FindingList/FindingDetail/ArtifactDownload` | API tests; stage0 browser E2E |
| Карточка запуска, jobs/attempts, диагностика и run-scoped findings | `apps/web/src/RunPage.tsx`, `api.ts`; `core/views.py: RunDetail/RunJobs` | `tests/e2e/run-details.spec.ts`, web API tests и jobs contract integration test |
| Secrets redaction / HMAC / strict report parsing | `scanners/adapters/gitleaks/parser.py`, `core/secret_keys.py`, `runner_views.py: RedactionKey` | Gitleaks unit/integration + real runtime/browser tests |
| SBOM projection / dependency admission | `core/sbom_services.py`, `core/sbom_views.py`, `scanners/adapters/syft/parser.py` | SBOM integration/unit + real runtime/browser checks |
| Dependency vulnerabilities / alias identity | `scanners/adapters/grype/parser.py`, `core/execution.py: finalize` | Grype unit + real offline DB run |
| Durable SSE replay и access/session recheck | `apps/api/core/events.py: read_batch/Events` | `tests/integration/test_events.py`, `tests/e2e/events.spec.ts` |

## Авторизация и управление доступом

```mermaid
flowchart TD
  REQ[Запрос пользователя] --> SESSION[Session authentication / active user]
  SESSION --> NS{Операция namespace?}
  NS -->|Да| OWNER[Org Owner или Group Owner в ancestry]
  OWNER --> ADMIN[Создать группу/проект; управлять ролями группы]
  NS -->|Нет| SUM[Сумма direct project + ancestor group roles]
  SUM --> PERM{Нужное permission есть?}
  PERM -->|Нет| DENY[404 inaccessible / 403 forbidden]
  PERM -->|Да| SERVICE[Business service + project scope checks]
  ADMIN --> GUARD[Org-scoped candidates / last owner / no self approver]
  GUARD --> AUDIT[Транзакция + audit]
  SERVICE --> AUDIT
```

| Ответственность | Файл / функция |
|---|---|
| Session/OIDC-only authentication | `core/authentication.py: PlatformSessionAuthentication` |
| OIDC state/nonce/PKCE/signature + explicit identity mapping | `core/oidc.py: begin/callback/user_for_claims` |
| Роли, permissions и inheritance | `core/authorization.py: ROLES/effective_access/group_ancestors` |
| Scope project lists и запрет superuser bypass | `core/authorization.py: accessible_projects/authorize` |
| Namespace authority | `core/authorization.py: can_create_project` |
| Create project/group, grant/revoke direct/group roles | `core/project_services.py` |
| HTTP serializers / administration endpoints | `core/project_views.py`, `config/urls.py` |
| Membership/audit persistence | `core/models.py: Membership/GroupMembership/AuditEvent/GroupAccessEvent` |
| UI forms и permission-based controls | `apps/web/src/ProjectAdmin.tsx`, `GroupsPage.tsx`, `main.tsx` |

Все `core/...` пути в этой таблице находятся в `apps/api/`.
UI скрывает недоступные действия, но решение всегда принимает backend.
HTTP views преобразуют запросы/ответы; изменяющие бизнес-операции сосредоточены
в services/execution/project_services. Часть read-side serialization и фильтрации
находится непосредственно в views — отдельного domain package пока нет.

## Инварианты текущей версии

- Один run → несколько ScannerJob → история JobAttempt. Configured live plan включает
  Semgrep, Gitleaks, Syft и зависимый Grype. Lost lease до дедлайна допускает
  одну новую попытку, ошибки parser/scanner и hard timeout не повторяются.
- `completed` означает завершение анализа, а не отсутствие уязвимостей или gate pass.
- Fingerprint v1: project + rule + normalized path + normalized source context hash;
  строка не входит. Неоднозначные совпадения не объединяются автоматически.
- Ручной triage сохраняет версии решений; нет auto-close отсутствующих findings ; ZIP gate оценивается отдельно.
- Finalize повторяем только с тем же payload hash; expired/revoked callback не
  меняет результат. Heartbeat не продлевает hard deadline.
- SSE передаёт статусы без source code; source-sensitive детали выдаются отдельно.

Gitleaks flow и границы маскирования: [ADR 0007](../adr/0007-gitleaks.md).

Syft/Grype workflow, coverage и DB freshness: [ADR 0008](../adr/0008-sbom-sca.md).

## Ручное решение по находке

```mermaid
sequenceDiagram
  actor A as Security Analyst
  participant W as TriagePanel
  participant T as core/triage.py
  participant D as PostgreSQL
  A->>W: Статус / классификация / причина
  W->>T: POST triage + expected_revision
  T->>T: Project scope / finding:triage / допустимый переход
  T->>D: Lock Project → Finding; сверка revision
  alt Версия устарела
    T-->>W: 409; обновить находку
  else Версия совпадает
    T->>D: Decision + Finding revision + AuditEvent атомарно
    T-->>W: 201; обновить деталь и историю
  end
```

| Ответственность | Код / проверка |
|---|---|
| Допустимые переходы, версия, транзакция и аудит | `apps/api/core/triage.py: TRANSITIONS/decide`; `tests/integration/test_triage.py` |
| Состояние и история решений | `core/models.py: Finding/TriageDecision`, migration 0010 |
| API и generated DTO | `packages/contracts/openapi.json`, `client.ts` |
| Форма, конфликт вкладок, история и права UI | `apps/web/src/TriagePanel.tsx`; `tests/e2e/triage.spec.ts` |

Security Analyst меняет решения; остальные роли не получают это право автоматически.
Повторное scanner observation сохраняет ручное решение. Для ZIP нет достоверной
branch lineage: отсутствие находки не закрывает её, повторное обнаружение не
открывает автоматически. Статус resolved не доказывает исправление и не даёт gate
pass. Accepted risk/исключения требуют отдельной будущей политики и approval.

## ZIP security gate

```mermaid
flowchart TD
  R[POST run_id / gate:evaluate] --> L[Lock run → project / повторная проверка прав]
  L --> I[Снимок jobs / observations / triage / snapshot / policy]
  I --> T{Run завершён?}
  T -->|Нет| P[pending]
  T -->|Да| TTL{Scan или DB устарели?}
  TTL -->|Да| X[expired]
  TTL -->|Нет| C{Все required scanners complete?}
  C -->|Нет| E[error]
  C -->|Да| F{High/Critical или secrets?}
  F -->|Да| B[fail]
  F -->|Нет| OK[pass]
  P & X & E & B & OK --> S[GateEvaluation inputs/hash/reasons + AuditEvent]
```

| Ответственность | Код / проверка |
|---|---|
| Фиксированная policy, capture, pure verdict, expiry и API | `apps/api/core/gates.py`; `tests/integration/test_gates.py` |
| Нормализованная severity observation | `core/execution.py: finalize`, `core/models.py: Observation` |
| Policy/evaluation persistence | `core/models.py: PolicyVersion/GateEvaluation`, migration 0011 |
| UI решения / причин / срока / JSON | `apps/web/src/GatePanel.tsx`; `tests/e2e/gates.spec.ts` |
| Реальные vulnerable/clean ZIP runs | `tests/e2e/gate_runtime.py` |

Gate использует observations только выбранного run. Нет автоматического exemption
по ручному status/disposition. В первой версии отсутствует API изменения policy;
Owner не может её ослабить. JSON решения не выдаёт source snippets или object keys.
Подробные ограничения и следующая итерация: [ADR 0010](../adr/0010-zip-security-gate.md).

## Рабочее пространство UI

```mermaid
flowchart LR
  S[Shell: Project Switcher + Live Jobs] --> H[Home]
  S --> C[Scanning]
  S --> F[Findings]
  S --> A[GET activity / accessible projects]
  H --> O[GET project overview]
  O --> K[Finding counts / Triage decisions / run jobs / latest-run gate]
  C --> CAP[GET scan capabilities]
  C --> ZIP[Upload snapshot → create run]
  F --> Q[GET findings / filters before pagination]
  Q --> D[FindingContent drawer]
  D --> E[Guarded details / revisioned triage]
```

| Ответственность | Код / проверка |
|---|---|
| Весь проект, trend и gate последнего запуска | `core/dashboard.py: Overview`; `tests/integration/test_dashboard.py` |
| Все доступные проекты, реальные running jobs | `core/dashboard.py: Activity`; `apps/web/src/Shell.tsx` |
| Фильтры до pagination и безопасные CWE/scanner metadata | `core/views.py: FindingList`, `dashboard.py: finding_metadata` |
| ZIP + capabilities и planned DAST | `apps/web/src/Scanning.tsx` |
| Home KPI / charts / jobs progress | `apps/web/src/Overview.tsx` |
| Drawer и общая карточка | `apps/web/src/Findings.tsx`, `FindingContent.tsx` |
| Browser regression | `tests/e2e/workspace-ui.spec.ts` и существующие scanner/access scenarios |

KPI «активные» исключают resolved/false_positive; weekly trend означает ручные
закрытия, не подтверждённые исправления. Gate никогда не вычисляется из KPI.
Подробности доступности и semantics: [ADR 0011](../adr/0011-project-workspace-ui.md).

## Портфель проектов

| Ответственность | Реализация |
|---|---|
| Authorized projects, latest/active run, gate expiry, filters до pagination | `apps/api/core/portfolio.py: Portfolio` |
| Declared metadata и namespace create authority | `core/project_services.py: create_project`, `project_views.py: ProjectInput`, migration 0012 |
| Построчный список, URL filters, live jobs progress, row→Home | `apps/web/src/Projects.tsx` |
| Accessible modal / team+stack fields / existing groups | `apps/web/src/ProjectAdmin.tsx: ProjectCreator` |
| Scope / filters / expiry / persisted metadata / no role elevation | `tests/integration/test_portfolio.py` |
| Реальная браузерная навигация, создание и mobile | `tests/e2e/portfolio.spec.ts` |

Portfolio использует последний созданный run для gate и активный run для состояния
исполнения, если такой есть. Не подставляет результаты другого проекта и не выводит
pass из нулевых counts. Подробнее: [ADR 0012](../adr/0012-project-portfolio.md).

## GitLab source → exact SHA → scan

```mermaid
sequenceDiagram
  actor U as Maintainer / Developer
  participant UI as GitLabSource
  participant API as repositories.py
  participant DB as PostgreSQL
  participant F as Source fetcher
  participant G as Approved GitLab
  U->>UI: Проверить approved binding
  UI->>API: repository POST secret_ref
  API->>G: Project metadata / default branch / languages
  API->>DB: Connection revision + audit
  U->>UI: Ref + optional expected SHA
  UI->>API: Create import + Idempotency-Key
  API->>DB: Queued SourceImport
  F->>DB: Claim + deadline
  F->>G: Resolve branch → SHA; fetch that SHA
  F->>F: Verify commit/tree; export blobs; inspect ZIP
  F->>DB: Check status / scope / revision / actor
  F->>DB: Snapshot origin + run + audit atomically
  UI->>API: Poll import → link to run
  Note over F,DB: Existing Temporal/scanner flow begins after import
```

| Ответственность | Код |
|---|---|
| Approved instance/secret_ref, bounded API и branch resolve | `core/gitlab.py` |
| Scope/permissions, idempotency, connection revision/cancel | `core/repositories.py` |
| Claim/recovery/finalization before scan | `services/fetcher/__main__.py` |
| Isolated Git env, exact SHA и safe blob export | `services/fetcher/git.py` |
| Commit-bound evaluation | `core/gates.py: GITLAB_POLICY/capture/verdict` |
| Configure local protected binding | `infra/dev/configure_gitlab.py` |
| UX source selection / stages / immutable links | `GitLabSource.tsx`, `RunPage.tsx`, `FindingContent.tsx` |

Для нового GitLab контекста нет фиктивного ZIP SHA=commit mapping; bytes и Git
identity сохраняются отдельно. CI pipeline/MR binding и enforcement остаются
следующим блоком. [ADR 0013](../adr/0013-gitlab-source-import.md).

## Настройка GitLab без CLI

`GitLabConnectionForm.tsx` → POST repository/credentials → `repositories.Credentials`
→ `gitlab_credentials.provision`: project role check, org allowlist/explicit Org
Owner approval, remote verification, private credential save + connection/audit.
GET RepositorySettings отдаёт только metadata/capabilities, не token. Неверные
credentials не заменяют старые. [ADR 0014](../adr/0014-gitlab-credential-ui.md).

## CI protected-push flow (ADR 0015)

Maintainer/Owner issues project/connection-bound expiring service token → trusted
GitLab push job posts exact context → server verifies pipeline + protected branch →
pins policy and queues exact-SHA import → four scanners → saved CI-context gate →
client exits zero only for fresh pass. Token revoke/expiry or issuer/connection
changes deny access. Human APIs do not accept this bearer token. MR/tag/fork, OIDC
workload exchange and mandatory merge/release protection remain pending real GitLab.

Real local GitLab CE acceptance (ADR 0016): vulnerable push → failed CI; fixed push
→ successful CI; token/source-credential revoke and rotation fail closed; repository,
pipeline and saved gate survive restart. Deleting AppSec job still permits a green
pipeline/merge in the test project. Mandatory merge/release remains an explicit gap.

## Trusted GitLab CI and detached MR (ADR 0017)

Manager configures pinned external CI path/runner IDs → GitLab signed job identity →
server verifies signature/claims and live project/job/pipeline → frozen source and
policy → four scanners → job-specific gate. Configured trust disables bearer fallback,
even paused. Detached same-project MR must reference current source SHA, approved
source/target refs and protected target; failed/skipped pipelines block native merge.
A successful job is still cached by GitLab: later gate expiry/hold requires a live
merge control; it is not provided by native pipeline-success settings alone.


## Merge admission / Security Hold — 2026-11-19

Security Approver alone creates/releases expiring reasoned Holds. Each change increments a conservative project security revision, including MR-scoped Holds; release/expiry never revives an older PASS. Broker merge requires the current same-project MR head pipeline, successful trusted job, exact source/target SHAs, fresh immutable-policy PASS and no applicable Hold. GitLab server hook enforces the admission boundary for direct UI/API/Git actions. Unknown outcomes use read-only reconciliation, never blind PUT retry. ADR 0018.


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
