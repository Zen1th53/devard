# Рабочая цель: Static MVP

Основание: запрос владельца довести проект до MVP, исходное ТЗ §§20–21.
По умолчанию целимся в Static MVP этапов 1–2. Уточнение полного/узкого scope и
параметры тестового GitLab запрошены; токены в чат не требуются.

Принятый этап 0 сохранён отдельно: .local/evidence/stage0-source-e315064ddf3c.tar.gz
и independent-review.md. Новая реализация не выдаётся за тот же accepted source hash.

Карты: [архитектура](architecture.md) · [бизнес-логика](business-logic.md) ·
[структура репозитория](repository-map.md).

## Готово в foundation

- Organization/Group/Subgroup/Project; создание проектов и групп через UI.
- Additive project roles, inherited group roles, default-deny central authorization,
  effective permissions и source доступа, project members UI, last Owner guard.
- Keycloak 26.8.2 + Authlib OIDC authorization code/PKCE/state/nonce/issuer/audience;
  explicit issuer/sub bindings, без email merge. Local password API и старые local
  sessions запрещены в OIDC-only mode. RP logout завершает app session и IdP session.
- Реальный Owner/Viewer OIDC browser scenario с create group/project и grant/revoke.
- Source-free durable SSE/replay, проверка memberships и session expiry/revocation.
- Реальные Semgrep E2E и durability после restart повторены через OIDC.

## В работе / остаётся до полного MVP

1. S3-compatible storage — выполнено: 18 старых объектов скопированы и сверены по
   SHA256; новый реальный scan хранит snapshot/report только в S3, без local fallback.
   Conditional PUT=412 и anonymous GET=403 проверены, local originals сохранены.
2. Temporal single-scanner workflow/admission и outbox dispatcher реализованы;
   реальные worker/server restart, history replay, duplicate delivery проверены.
   Multi-job/retry foundation реализован (ADR 0006); runner identity/revocation остаётся.
3. GitLab source exact SHA, approved instances/refs и secret_ref реализованы;
   реальный instance и CI pipeline/MR binding пока не приняты.
4. Gitleaks, Syft→Grype, immutable versions/digests/feed provenance, real runs — выполнено.
5. Ручной finding lifecycle/triage и SBOM UI — выполнено. Policy и воспроизводимый
   exact-SHA security gate — следующий блок.
6. GitLab gate template/enforcement для подтверждённой версии/редакции; final E2E
   и независимая проверка текущей интегрированной ревизии.

Group membership administration API/UI реализованы: назначение/отзыв additive
ролей для выбранной группы, namespace authorization, защита последнего direct
Group Owner, запрет self-grant Security Approver, отдельный аудит с actor/subject/role.
Проверены 24 PostgreSQL integration tests, 21 unit test и real Keycloak browser
scenario с назначением/отзывом роли группы. Onboarding/invites и более широкая
матрица остаются отдельной работой. Production hardening/restore/load — позже, без
расширения MVP на DAST, CodeQL и произвольные workflows.

## Внешний prerequisite

Для реальной GitLab-приёмки нужны instance URL, version/edition и тестовый проект.
Без них можно реализовать и проверить контракт/fixtures, но нельзя объявить real
GitLab exact-SHA/gate/enforcement пройденными. Полный MVP пока не завершён.

## UI после Temporal

Карточка запуска `/scan-runs/:id`: translated preparing, даты/длительность,
coverage, jobs/attempts/diagnostic codes, cancel по permissions, run-scoped
findings с pagination. Ошибки API сохраняют validation details; 5xx дают
нейтральное сообщение. Проверены real browser desktop/mobile 390px, Viewer
read-only и invalid ZIP; 27 PostgreSQL tests + 21 unit + 6 web tests.
Отдельная навигация `/groups` реализована: org/group selection, ancestry path и
permission-based members UI; real Owner grant/revoke проверен в браузере.
Более полная accessibility проверка остаётся.

## ZIP diagnostics

Expansion rejection distinguishes archive_unpacked_limit from archive_ratio_limit;
HTTP 400 includes detail/code/path/limit/observed (strings) and UI shows the readable
message. Limits unchanged: 250 MiB ZIP, 1 GiB unpacked, per-file ratio 100:1.
Juice Shop source commit 266448aba68cd8ba5915f526a128da4fa7bc3f9f reproduces ratio
rejection at test/files/invalidSizeForClient.pdf. This is a legitimate highly
compressible test fixture, not evidence of an attack. Content-preserving ZIP_STORED
repacking is suitable for testing under the same bounds; never silently drop files.

## JS/TS profile и Juice Shop

Выполнено: 4 local rules (Python eval/shell; JS/TS eval/request-to-SQL), shared
source suffix support, parser v2, frozen profile languages/rule count в Run UI.
Реальный pinned Juice Shop: 8 observations, coverage partial, 12 syntax errors;
исходные файлы не удалены и не изменены. SQL flows login.ts/search.ts обнаружены.
Подробности/ограничения: [ADR 0005](../adr/0005-semgrep-js-ts.md).

## Multi-job foundation

FK jobs/attempts, per-job profile/coverage/required/budget, aggregate run status,
один lost-lease retry у новых jobs, UI истории attempts выполнены. Live plan
по-прежнему Semgrep-only: следующим подключается настоящий Gitleaks.

Проверено на текущем блоке: 40 PostgreSQL integration tests, 23 unit и 6 web tests;
6 real browser scenarios (Juice Shop, retry history/mobile, OIDC roles, Viewer,
SSE и Semgrep). Natural lease expiry → attempt #2 → one accepted real finding,
Temporal worker/server restart + history replay/redelivery и S3 hashes прошли.
Multi-scanner aggregation проверена на seed states только как business-logic tests;
второй настоящий scanner ещё не подключён. Independent integrated review впереди.

## Gitleaks

Configured live plan: Semgrep + Gitleaks. Real positive/negative synthetic-secret
runs, masking before report upload/storage, project HMAC identity, safe download
and Viewer denial проверены. Source ZIP сохраняется исходным, не маскируется.
ADR 0007; следующие adapters — Syft/Grype, затем triage/gate и GitLab.

Проверки Gitleaks-блока: 45 PostgreSQL integration, 32 unit, 6 web tests;
7 real browser scenarios. Two-scanner positive/negative run, natural lease retry,
Temporal restart/replay и S3 verification прошли. Независимая приёмка полного MVP
ещё не выполнена.

## SBOM и SCA

Syft 1.57.2 → CycloneDX 1.7 → offline Grype 0.122.0 реализованы. SBOM UI,
components/licenses/search/pagination, dependency jobs, immutable artifact binding,
DB SHA/version/date/freshness, reported CVE aliases/fixes/CVSS реализованы.
Контрольный lockfile дал 2 компонента и 4 реальных Grype matches. Juice Shop
проверен всеми четырьмя jobs с partial coverage, без установки зависимостей.
ADR 0008. Следующие обязательные блоки: triage/lifecycle, policy/gate и GitLab.

SCA-блок проверен: 50 PostgreSQL integration, 40 unit, 6 frontend tests и 8 real
browser scenarios. Контрольный exact-version SBOM дал 2 компонента / 4 Grype
matches. All-four-job Juice Shop проходил за ~40 секунд с partial coverage.
Natural lease retry, Temporal restart/replay/redelivery и S3 hashes повторены
на новом конвейере. Final independent integrated MVP review остаётся впереди.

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

## CI protected-push slice — актуальное продолжение

CI service token, server-verified pipeline/project/ref/SHA, pinned policy и Python
client/YAML реализованы (ADR 0015). UX токенов находится в Scanning → GitLab.
Покрытие пока protected branch push: MR/tag/fork не принимаются. Сервисный токен
не удостоверяет исполняемый job как OIDC workload identity; обязательность задания
и защита merge/release нуждаются в реальной GitLab приёмке.

Дальше по Static MVP:
- Подключённый реальный GitLab: version/edition, два commit-сценария, pipeline и
  фактические protected branch/merge/release controls.
- GitLab OIDC identity exchange, MR/merged-result/fork semantics, обязательность
  gate и предотвращение CI job/variable bypass на целевой редакции GitLab.
- Отдельные runner identities, rotation/revocation и запрет callbacks от отозванного
  runner; общий bootstrap token пока остаётся техническим ограничением.
- Policy pinning для всех запусков (в CI уже есть), manual hold/approval semantics.
- Финальный integrated E2E/recovery и независимая приёмка актуальной ревизии.

DAST, SonarScanner/Trivy/CodeQL, Jira/GitLab tickets, custom rulesets и отдельные
scan exclusions остаются дальнейшим расширением после Static MVP.

## После реальной локальной GitLab-приёмки

GitLab CE 19.5.6 установлен в Docker; source/protected-push CI, fail→pass, revoke,
rotation и restart проверены на настоящем GitLab Runner. ADR 0016. Первый пункт
предыдущего списка закрыт для этого локального instance и реализованного push scope.

Главный следующий блок теперь подтверждён тестом: защита от удаления/подмены gate
job/client/CI variables. Сейчас green pipeline без AppSec всё ещё можно merge.
Нужны trusted CI configuration/client, GitLab OIDC exchange и конкретные правила
MR/merged-results/fork/release; затем runner identities/revocation, hold и независимая
итоговая приёмка. Static MVP целиком ещё не принят.

## После trusted CI/OIDC/MR

Удаление job/замена client больше не обходит gate для обычного Developer в настроенном
GitLab CE стенде. Protected push и detached same-project MR работают через signed job
identity и pinned external config. Проверены реальные fail/pass, новый MR SHA,
merge 405/200, variable/role boundaries и skipped pipeline. ADR 0017.

Следующий приоритет: авторитетный контроль merge при истёкшем gate, новом hold или
изменившейся policy после уже зелёного job. Native pipeline-success check хранит
исторический green; нужен live merge control/broker с ограниченными merge rights.
Затем — merged-result/fork/train/release semantics, отдельные ASOC runner credentials
с rotation/revoke, hold/approval и независимая интегральная приёмка. Общая готовность
Static MVP этим срезом не объявляется.


## Merge admission / Security Hold — 2026-11-19

Live delayed-merge freshness and basic Security Hold are implemented for the managed local GitLab CE same-project detached-MR scope (ADR 0018). Direct native merge is blocked by a server hook; broker rechecks gate age, current SHA/job/policy/trust and Holds. New priority: per-runner ASOC identities with rotation/revocation, then explicit merged-result/fork/train/release semantics, waiver/approval workflow, and independent integrated acceptance. DAST, scanner/ruleset expansion and tracker integrations remain later product scope. Full Static MVP is not declared accepted.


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
