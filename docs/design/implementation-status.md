# Состояние реализации

Актуальная карта: [архитектура](architecture.md), [бизнес-логика](business-logic.md),
[файлы](repository-map.md), [план MVP](mvp-plan.md).

Текущее состояние: ZIP / approved GitLab branch → exact SHA → Semgrep + Gitleaks + Syft → Grype → сохранённые
находки/SBOM → UI; ручной triage и ZIP baseline security gate реализованы.
Остаются расширение policy, GitLab exact SHA/enforcement, runner identity и финальная
интегрированная приёмка. Далее — хронологический журнал, старые ограничения
описывают соответствующую ревизию, а не текущую реализацию.

В репозитории реализованы:
- Contracts/ADR/threat model/ERD/lifecycle/traceability; JSON Schema и OpenAPI
  validation, генерируемые TypeScript DTO.
- Django/DRF/PostgreSQL и migrations: project memberships, sessions/CSRF,
  bounded ZIP quarantine/snapshot, idempotent runs, queue/lease/fencing,
  transactional outbox/audit, cancel, heartbeat/report/finalize.
- Semgrep adapter с собственными Python rules, bounded parser, severity,
  source-derived evidence, immutable provenance, fingerprint v1/ambiguity,
  observations/findings/occurrences/evidence и guarded downloads.
- Rootless Linux Podman runner: allowlisted digest/profile, resource policy,
  network none, runtime timeout, startup/periodic reaper, capability callbacks.
- React/TypeScript/Vite UI: login, project, ZIP/run/cancel, polling, findings,
  source-sensitive details и provenance. UI отображает данные API, без mock findings.
- uv/pnpm lockfiles, dev bootstrap/supervisor, PostgreSQL Compose option,
  health/readiness, fixtures, CI, local/runner runbooks, opt-in E2E/restart/recovery.

Проверено: unit tests ZIP/parser/body limit/runtime argv; PostgreSQL integration
(authz/CSRF/idempotency/parser/finalize/expiry/cancel/source restrictions);
Django check/Ruff; JSON Schema/OpenAPI; TS/Vite build; Vitest; Playwright
login/ZIP/create/cancel/Viewer. Браузерная проверка обнаружила и помогла исправить
ошибку logout cache. Команды и ограничения: ../runbooks/local-development.md.

На macOS внутри repo работают переносимый PostgreSQL 17.12, API 8000 и UI 5173.
Версии Python и frontend установлены в .local/.venv, без системной установки.
Digest PostgreSQL и Semgrep 1.145.0 разрешены через registry; platforms зафиксированы
в ../../infra/dev/images.json. Registry resolution не доказывает runtime/license.

ПРОВЕРЕНО НА LINUX: Semgrep 1.145.0 explicit OSS-only, реальный ZIP→finding→UI,
resource isolation и M2 crash/timeout/startup reap/late finalize 409. VM одобрена
владельцем и создана в .local/lima. Профиль активирован; новые runs исполняются,
старые pending не включаются автоматически. Persistence после control-plane
restart фиксируется в .local/evidence/restart.json с PID/generation и run ID.

Независимое принятие integrated-source/runtime evidence — отдельное условие H1.
Актуальный verdict, проверенный source SHA256 и ограничения находятся в
.local/evidence/independent-review.md. Fresh-context same-provider review не
подменяется fixture или собственными автоматическими тестами; при изменении
исходников требуется повторная проверка соответствующего снимка.

После этапа 0 реализованы OIDC/Keycloak, additive project/group RBAC с
administration UI/API, S3 и durable SSE. Проверки текущего блока: 24 PostgreSQL
integration + 21 unit, browser OIDC membership scenario и TS/Vite build.
Temporal single-scanner workflow и реальные outage/replay checks реализованы
(ADR 0004); integration suite теперь 26 tests.
Полный MVP ещё не завершён: runner identity, GitLab, остальные scanners,
policies/gates/triage остаются planned. DAST и production hardening — позже.
MARSHAL не запускался; исходное ТЗ и служебные инструкции не изменены.

JS/TS расширение (ADR 0005): four-rule Semgrep profile, parser v2 и frozen profile
в UI; real Juice Shop ZIP→scan→SQL finding passed с явным partial coverage.

Multi-job foundation (ADR 0006): migration 0008, per-job profiles/coverage/budget,
run aggregation, bounded lost-lease retry и полная история attempts в UI.
Live plan остаётся Semgrep-only. Проверки: 40 PostgreSQL integration + 23 unit +
6 web tests; 6 real browser scenarios, natural-expiry retry, Temporal replay,
S3 hash verification. Это не приёмка Gitleaks/SCA/gate или полного MVP.

Gitleaks (ADR 0007) подключён вторым реальным обязательным job в локальном
профиле. Redacted reports/evidence и project HMAC; original source ZIP не меняется.
Syft/Grype, GitLab и gate остаются planned.

Gitleaks validation: 45 integration / 32 unit / 6 web tests; 7 real browser
scenarios, two-engine positive/negative, lost-lease retry и Temporal replay.

SCA (ADR 0008): Syft/Grype работают, inventory и уязвимости видны в UI.
Пустой/неполный SBOM и stale DB не дают complete coverage. ZIP remains the input;
GitLab/image/external SBOM imports and gate acceptance are not claimed complete.

Проверки SCA: 50 integration / 40 unit / 6 web tests и 8 real browser scenarios.
Четыре jobs, зависимый SBOM input, DB pinning/freshness, real retry/replay/S3
проверены; source-only input без dependency manifests остаётся partial/unsupported.

## Ручной triage — текущий блок

Реализованы версии решений с причиной/автором/аудитом, статусы
open/confirmed/in_progress/resolved/reopened, отдельная классификация
active/false_positive, API и UI истории. Запись требует finding:triage
(Security Analyst); конфликты версий дают 409. Повторные observations сохраняют
решение. Нет автоматического закрытия/повторного открытия по ZIP, accepted risk
и gate pass по ручному статусу. ADR 0009. Далее: policy/gate, GitLab exact SHA,
runner identity и интегрированная приёмка; полный MVP ещё не завершён.

Проверки triage-блока: 55 PostgreSQL integration, 40 unit, 6 frontend tests;
9 browser scenarios прошли (реальные scanners, Juice Shop, SBOM, triage, RBAC,
SSE, retry UI). TS/Vite build, OpenAPI/generated DTO, Ruff и migration check
прошли. Restart/replay в этом блоке заново не запускались; их SCA-проверки
сохранены отдельно. Evidence triage: `.local/evidence/triage.json` и
`triage-mobile.png`; причина E2E явно помечает тестовое решение.

## ZIP gate — текущий блок

Реализованы static-zip-v1, PolicyVersion/GateEvaluation, сохранённые inputs/hash,
причины, TTL, authenticated API и GatePanel. Четыре required scanners, High/Critical
и secrets; partial/error/missing/unknown не дают pass, triage не даёт exemption.
ADR 0010. Это ZIP baseline, не GitLab exact-SHA/CI enforcement. До полного MVP
остаются GitLab binding/enforcement, расширение policy (holds/waivers/authority),
runner identity/revocation и финальная интегрированная приёмка.

Проверки ZIP gate: 66 PostgreSQL integration, 40 unit, 6 frontend; OpenAPI,
generated DTO, Ruff, migrations и TS/Vite build прошли. Два реальных four-scanner
runs дали vulnerable→fail и clean→pass; 4 browser scenarios (gate, обе точки входа
OIDC, RunPage) прошли. Скриншот gate-mobile.png проверен. Temporal recovery и полный
набор scanner browser scenarios в этом блоке заново не запускались; предыдущие
проверки сохранены как историческое evidence. Независимая приёмка новой ревизии
ещё не выполнена.

## Workspace UI — текущая итерация

Реализованы dark Header/Sidebar, project switcher и глобальный Live Jobs;
Home с реальным gate последнего запуска, KPI, 30-day UTC trend, категориями и
Pipeline; Scanning с ZIP и фактическими capabilities; Findings с server-side
filters до pagination и доступным drawer. Существующие triage, source restrictions,
SBOM, gate и access administration сохранены. ADR 0011.
Git/DAST/custom profiles/ticket integrations в UI явно недоступны; новые scanners
не выдаются за подключённые. Дальнейшая backend-цель GitLab exact SHA не заменяется
этой UI-итерацией.

Проверено: 70 PostgreSQL integration, 40 unit, 6 frontend tests, TS/Vite build,
OpenAPI/generated DTO, Ruff и отсутствие новых migrations. 13 применимых browser
scenarios прошли (12 в общем прогоне; membership scenario после обновления
ожидания заголовка повторён успешно). Workspace keyboard/mobile сценарий тоже
повторён. Реальные новые Juice Shop и Semgrep ZIP runs прошли в новом UI.
Post-restart-only browser scenario в этой итерации не запускался; новая независимая
приёмка полного MVP не заявляется.

## Portfolio UI — текущая итерация

«Все проекты» заменён построчным портфелем: real gate/active severity/job progress,
search, gate filters и pagination до перехода в Home. Создание — native modal,
optional declared stack/team сохраняются в БД (migration 0012), роли не меняются
из-за team label. Старые неизвестные metadata явно не указаны; Git branch/repo
не генерируются. ADR 0012. Home/Scanning/Findings и planned границы сохранены.
Проверки: 74 PostgreSQL integration, 40 unit; 9 browser scenarios прошли,
TS/Vite build, OpenAPI/generated DTO и Ruff прошли. Исторические recovery и
полный real scanner rerun в этом блоке не повторялись; полный MVP ещё не принят.

## GitLab source slice — текущая итерация

Реализованы approved project-bound secret refs, connection verification,
branch HEAD → exact SHA, durable import/cancel/recovery, safe Git blob export,
snapshot origin/provenance, static-gitlab-v1 и соответствующий UX. ADR 0013.
Настоящие Git fetch + четыре scanners + UI/gate прошли на **protocol fixture**;
real_gitlab_server:false. Это не приёмка реального GitLab и не CI enforcement.
Реальные instance/version/edition/test repository по-прежнему нужны; CI service
identity, pipeline/MR binding, webhooks/template/enforcement — следующий блок.

Проверки source slice: 83 PostgreSQL integration, 44 unit, 6 frontend tests;
10 browser regressions и отдельный protocol-fixture browser с реальными Git,
S3 и всеми четырьмя scanners прошли. Expected SHA mismatch, отмена/late worker,
отзыв membership/account, connection revision и source identity проверены.
OpenAPI/generated DTO, Ruff, migrations и TS/Vite build прошли. Vite private
runtime-file access закрыт и проверен 403 на probe без секретов. После fixture
GitLab настройки удалены, UI/API/fetcher восстановлены. Реальный GitLab server,
version/edition и CI enforcement не считаются принятыми.

## GitLab credential UI

Добавлена форма подключения без CLI: URL, numeric Project ID, password token,
allowed refs, проверка доступа и сохранение private credential. Новый origin
разрешает Organization Owner отдельным checkbox; project roles не обходят этот
allowlist. Неверные credentials не заменяют старые; token не возвращается через
API и очищается в форме. ADR 0014. Реальный GitLab/CI acceptance ещё ожидаются.

Проверки credential UI: 88 PostgreSQL integration, 44 unit, 6 frontend tests;
4 browser regressions и отдельный полный GitLab-protocol-fixture сценарий с пустой
конфигурацией → добавлением через UI → real Git/scanners → gate прошли. TS/Vite,
OpenAPI/DTO, Ruff и migration check прошли; дополнительных migrations не нужно.

## CI protected-push slice — текущая итерация

Реализованы session/CSRF выдача одноразового CI service token, SHA256-only хранение,
24h default / 7d max, expiry/revoke, project/connection revision и issuer-rights
binding. Dedicated bearer допускается только /ci/checks. Сервер проверяет GitLab
pipeline/project/ref/SHA/source=push/tag=false и protected branch. CI import получает
pipeline SHA даже после изменения HEAD. PolicyVersion фиксируется при создании
CICheck; его единственный gate хранит CI context и не продлевается повторным poll.
UX: Scanning → GitLab → GitLab Security Gate; выдача, скрытие, срок/статус и отзыв.
Python stdlib client + YAML example добавлены в integrations/gitlab/. ADR 0015.

Проверено: 108 PostgreSQL integration, 59 unit, 6 frontend tests, TS/Vite build,
OpenAPI/generated DTO, Ruff и migration check. Полный protocol-fixture browser
прогон прошёл: подключение из пустых настроек → token UI → Python CI client →
real Git/S3/four scanners → fail с exact pipeline/SHA и exit 1 → revoke → 401.
Дополнительно 5 browser checks прошли: CI download/template/mobile/viewer,
workspace, оба OIDC origins и private-file deny. Это сервисный bearer fallback, не OIDC
attestation job identity. Реальный GitLab/version/edition, MR/tag/fork context,
обязательность merge/release, webhooks/statuses, runner identity/revoke, hold и
независимая интегральная приёмка остаются.

## Real Docker GitLab CE acceptance — 2026-11-18 local

Реальный GitLab **CE 19.5.6** и GitLab Docker Runner установлены в отдельном профиле
Colima. Это уже real_gitlab_server:true, не protocol fixture. Подключение и CI token
выданы через UI. Pipeline 2 дал fail на уязвимом commit, pipeline 3 — pass после
исправления; работали четыре настоящих сканера. Wrong SHA/project/instance/MR/policy
отклонены, idempotency и CI revoke проверены. GitLab source credential revoke → 503;
rotation → прежний CI token 401; новый CI token → последний pipeline 10 pass.
Restart GitLab и AppSec сохранил repo SHA, pipeline и тот же saved gate/policy/context.

Найден и исправлен дефект: token-only rotation при стабильном secret_ref не менял
connection revision. Добавлен regression test; same-token verify остаётся idempotent.

**Обнаруженный незакрытый обход:** удалить AppSec job, получить green pipeline и
merge HTTP 200 оказалось возможно. Pipeline success requirement не доказывает,
что AppSec выполнялся. Test repository восстановлен, pipeline 10 pass. Mandatory
merge/release, trusted CI configuration/client, OIDC, MR/tag/fork, per-runner identity,
hold и независимая интегральная приёмка по-прежнему не закрыты. ADR 0016.

Итоговые проверки этой итерации: 109 PostgreSQL integration, 59 unit; OpenAPI,
generated DTO, Ruff, migration check и TS/Vite build прошли. Два real-GitLab browser
сценария (setup и GitLab/AppSec inspection) прошли; настоящие GitLab pipelines,
credential boundary checks и restart выполнены отдельными runtime scripts.
Итоговый Docker GitLab healthy, Runner запущен. Credentials и state оставлены в
private .local; конфигурация активного подключения/CI восстановлена после probes.

## Trusted GitLab CI / workload OIDC / detached MR — текущая итерация

ADR 0017, migration 0016. CI definition/client вынесены в отдельный security GitLab
project, top-level file pinned по SHA; immutable image, Python isolated mode и no
checkout. CITrust проверяет внешние настройки/runner IDs и signed GitLab job identity.
JWKS/RS256, issuer/audience/exp/nbf/iat/project/job/pipeline/ref/SHA сверяются отдельно
с живыми GitLab API metadata. JWT не сохраняется. Наличие trust отключает legacy
bearer path, включая paused trust. Добавлены administration UI и pipeline/job/MR
links в captured gate, отдельный OIDC CI API и source-only detached MR внутри проекта.

Реальный GitLab CE 19.5.6: job/client deletion + shadow module → pipeline 40 fail;
clean source → 41 pass; MR !3 pipeline 42 fail / merge 405, новый SHA 43 pass / merge
200. Developer не изменил settings/policy/variables. `[ci skip]` pipeline 46 skipped /
merge 405. Проектные файлы восстановлены; pipeline 48 pass без legacy CI secret.
Восемь saved OIDC gates воспроизведены идентично; итоговый pipeline 49 pass. Read-only GitLab metadata credential
использует Maintainer role для чтения поля variable override; write scope не выдан.

Закрыт ранее подтверждённый Developer-обход через замену source-owned CI job/client
на этом настроенном стенде. Trusted settings/policy/runner administrators остаются
границей доверия. GitLab cached green после завершения job не проверяет текущий
expiry/hold при позднем merge; merge broker/live check, release/hold, forks,
merged-results/trains, ASOC runner identities и независимая full-MVP приёмка остаются.

Проверки OIDC/MR итерации: 131 PostgreSQL integration, 60 unit, 6 frontend tests,
TS/Vite build, OpenAPI/generated DTO, Ruff и migration check прошли. Три browser
сценария прошли: OIDC trust + MR/job/config provenance (desktop/mobile), legacy CI
setup/download/role boundaries, workspace regression. Pinned live CI file совпал
с output текущего генератора. Неиспользуемые acceptance source credentials отозваны,
старые AppSec project variables удалены. Стенд оставлен на OIDC trust.


## Merge admission / Security Hold — 2026-11-19

ADR 0018 / migration 0017: live exact-SHA merge broker, managed GitLab pre-receive enforcement, durable receipt/reconciliation and Security Hold authority/history/UI implemented. Hold create/release increments project revision, stale PASS remains invalid; portfolio/overview/gate metadata use effective state. Source and merge secrets are separate private files. Real CE four-scanner acceptance passed: native merge denied, expiry/wrong SHA/Hold rejected, release does not revive PASS, new CI passes, admission API outage denies, broker merge succeeds with matching receipt. Per-runner identities, broader MR/release semantics, waivers and independent full-MVP acceptance remain outstanding.

Validation for this slice: 151 PostgreSQL integration, 68 unit, 6 frontend and four
browser scenarios passed, together with TS/Vite, Ruff, OpenAPI/DTO and migration
checks. Real MR !6 pipelines 53/54, server hook receipt and outage/freshness/Hold
boundaries passed; 38 historical gate replays matched. This is the configured local
GitLab CE scope, not independent complete Static MVP or production acceptance.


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

Текущие результаты проверки доступности, локальной нагрузки, восстановления, GitLab, Jira, SonarQube, правил Semgrep и импорта OpenAPI собраны в [приёмке пилота](pilot-readiness.md).
