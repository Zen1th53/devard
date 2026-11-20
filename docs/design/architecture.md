# Техническая архитектура и развитие

Актуализировано 2026-11-18 по коду, включая четыре scanner jobs, ручной triage, ZIP security gate и workspace UI с портфелем проектов, trusted GitLab CI/OIDC и same-project detached MR. Это карта текущей реализации,
а не подтверждение готовности всего MVP. Исходное ТЗ не изменяется.

## Реализованная система

```mermaid
flowchart LR
  U[Пользователь] --> WEB[React: Portfolio / Shell / Home / Scanning / Findings drawer :5173]
  WEB -->|HTTP API + session/CSRF| API[Django / DRF :8000]
  WEB -->|SSE статусов; REST fallback| API
  API <-->|OIDC code + PKCE| IDP[Keycloak :8180]
  CI[Trusted GitLab job / no source checkout] -->|GitLab ID token + exact context| API
  API -->|Configured JWKS + live job/pipeline/settings| GLAB
  API --> AUTH[Authorization: additive project/group roles]
  API --> SVC[Бизнес-сервисы: snapshots / runs / finalize / memberships / triage / gate / project pulse / portfolio]
  SVC --> DB[(PostgreSQL :5432)]
  FETCH[Source fetcher / durable import queue] --> DB
  FETCH -->|Approved origin / exact SHA / no checkout| GLAB[GitLab]
  FETCH -->|Validated immutable snapshot| S3
  SVC --> S3[(S3: SeaweedFS :8333)]
  REAP[Orchestrator: Temporal worker + outbox dispatcher] --> DB
  REAP <--> TEMP[(Temporal :7233 / durable history)]
  subgraph VM[Linux VM / Lima]
    RUN[Python runner / systemd] --> POD[Rootless Podman]
    POD --> SEM[Semgrep OSS / Python + JS + TS / local rules]
    POD --> GL[Gitleaks dir / pinned config]
    POD --> SY[Syft → CycloneDX / SBOM]
    SY --> GR[Grype / offline readonly DB]
    GR -->|Findings + DB provenance| API
    GL --> RED[Trusted runner redactor / project HMAC]
    RED -->|Redacted report only| API
  end
  RUN -->|lease / heartbeat / input / report / finalize| API
```

Control plane, IdP, PostgreSQL и S3 в локальном стенде работают на macOS;
недоверенный scanner — в Linux VM. Browser обращается к API через Vite proxy.
Runner использует обратный SSH tunnel к API и не получает DB/S3/OIDC credentials.
Scanner получает read-only source/rules, работает без сети и с ограничениями
CPU/RAM/PIDs/времени. Это текущая локальная топология, не production deployment.

PostgreSQL хранит метаданные, права, состояния, находки, evidence и события.
S3 хранит ZIP snapshots и JSON reports; server-generated keys и SHA256 связывают
их с БД. LocalStorage остаётся явным режимом разработки/тестов; автоматического
fallback из S3 нет. Локальный quarantine используется временно и при S3.

OIDC identity связывается с пользователем по issuer/sub, без merge по email.
HttpOnly session хранится на стороне приложения; browser не хранит OAuth tokens.
Namespace Owner управляет namespace, но сам по себе не получает исходники проекта.
Source-sensitive snippets и raw artifacts требуют отдельных прав на backend.

## Развитие до Static MVP

Пунктирные узлы ниже обозначают **незавершённые блоки**; готовая часть указана явно. Порядок — рабочий план, без обещания дат.

```mermaid
flowchart TD
  NOW[Готово: ZIP / четыре scanners / SBOM / triage / ZIP gate / OIDC / RBAC / S3 / Temporal]
  NOW --> P[1. Расширение policy: holds / waivers / mandatory inheritance]
  P --> G[2. CI remaining: delayed merge freshness / fork / merged-result / release]
  G --> R[3. Runner identity / revocation]
  R --> E[4. GitLab CI enforcement + integrated E2E / independent review]
  E --> MVP[Static MVP принят]
  MVP --> L[Позже: DAST / CodeQL / production restore и load]
  classDef planned stroke-dasharray: 5 5;
  class P,G,R,E,MVP,L planned;
```

Temporal теперь разрешает переход preparing → queued через idempotent activity и
ведёт durable workflow до terminal status. Реальные outage/replay checks пройдены;
per-runner identity/revocation ещё остаются. Детали: [ADR 0004](../adr/0004-temporal-orchestration.md).
Миграция multi-job/attempt и агрегация coverage выполнены (ADR 0006).
Configured live plan: Semgrep + Gitleaks + Syft → Grype (ADR 0007/0008).
Ручной triage реализован (ADR 0009). ZIP baseline gate реализован (ADR 0010); следующий этап — GitLab binding и расширение policy. Gate нельзя считать pass при missing/error/partial обязательном scanner.
ZIP не получает фиктивный Git SHA. GitLab source import реализован (ADR 0013); CI service token/protected push реализованы (ADR 0015); trusted external CI/OIDC и same-project detached MR реализованы и проверены (ADR 0017).
Локальный реальный GitLab CE 19.5.6 развёрнут в Docker и прошёл source/protected-push CI
приёмку (ADR 0016). Обход удаления job закрыт для Developer через закреплённый
внешний CI-файл и клиент; MR fail/pass/skip/права проверены (ADR 0017).
Свежесть при отложенном merge, hold и release ещё не приняты.

## Связанные карты и правила обновления

- [Бизнес-процессы и функции](business-logic.md).
- [Структура файлов и границы ответственности](repository-map.md).
- [ER-диаграмма](data-model.md), [состояния](lifecycle.md).
- [Статус и оставшаяся работа](mvp-plan.md), [запуск стенда](../runbooks/mvp-runtime.md).

При изменении API, моделей, deployment boundary или scanner flow обновлять эти
карты в том же коммите. Для нового этапа переносить узлы из planned только после
реального исполнения и соответствующих проверок. Исторические ADR и MARSHAL
design inputs сохраняются; фактическая текущая карта находится здесь.

Локальная GitLab-инфраструктура: отдельная Docker/Colima VM, persistent GitLab
volumes, GitLab Docker Runner и loopback API tunnel. Scanner VM не заменена.
Схема production TLS/network и полный merge/release lifecycle этим стендом не заявляются.


## Merge admission / Security Hold — 2026-11-19

Merge admission and Security Hold: ADR 0018. Home exposes reasoned project/MR Holds and exact-SHA merge preflight. A separate merge broker calls GitLab with its own project bot; a managed Gitaly pre-receive hook obtains a signed, one-attempt permit from the internal API. Durable MergeAttempt receipts and explicit reconciliation handle uncertain remote/local commits. Merge credentials live in a separate private config, source/scanner flows do not load it. Project admission locking serializes Hold/merge administration; this is not a distributed atomic ref-write transaction.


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
