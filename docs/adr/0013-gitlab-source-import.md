# ADR 0013: GitLab branch → exact SHA → snapshot → существующий scan

Статус: реализован source slice, 2026-11-18. Real GitLab instance acceptance и CI
merge enforcement **не выполнены**: URL/version/edition/test repository ещё не
предоставлены. Протокольный fixture отдельно маркируется, не выдаётся за GitLab.

UI provisioning credentials добавлен позже в [ADR 0014](0014-gitlab-credential-ui.md);
ниже сохранён scope первой source-итерации.

## Contract first и scope

OpenAPI описывает RepositorySettings, SourceImport и discriminated SourceOrigin
(zip либо полный gitlab identity). Миграции 0013–0014: RepositoryConnection,
SourceImport и SourceSnapshot.origin, language metadata. Run/Gate metadata содержат
source; старые snapshots остаются ZIP без фиктивного SHA.

Maintainer/Owner с repository:edit + credential:write подключает только заранее
одобренный credential ref, привязанный к **этому platform project UUID** и numeric
GitLab project ID. UI не принимает произвольный remote URL или токен. Сервер
проверяет project metadata/default branch/languages через API. Неизменная повторная
проверка обновляет verified_at без увеличения revision; смена binding/scope/path
увеличивает revision и запрещает завершать старые imports.

Developer с scan:run:static создаёт durable SourceImport: разрешённая branch и
optional expected_sha. Branch разрешается один раз через GitLab branches API.
Expected SHA — защита текущего HEAD от изменения; arbitrary historical SHA, tags,
MR/fork/merge-result/pipeline contexts в эту итерацию не входят. Клиент не может
передать ему доверенный repository identity. Idempotency-Key bound к actor,
project, payload и connection revision; конфликт даёт 409.

## Credentials и approved instances

APPSEC_GITLAB_CONFIG указывает приватный 0600 JSON (default .local/gitlab.json).
instances содержат HTTPS origins, credentials — project-bound secret refs с
platform project UUID, instance ID, numeric GitLab ID, token и allowed_ref patterns.
Только оператор сервера меняет allowlist/secret backing. Это локальное protected-file
хранилище для MVP, не заявление о Vault/KMS/HA/rotation automation. В БД хранится
secret_ref, не значение. Vite dev-server явно запрещает файловую выдачу .local,
.venv, .git, .marshal и key/env files; regression проверяет 403 до авторизации
на безвредном private probe. Новая версия supervisor при restart перестраивает env,
чтобы удалённые настройки не оставались из предыдущей generation.

Provisioning — infra/dev/configure_gitlab.py с hidden prompt либо --token-file
0600; token не передаётся в argv и не печатается. Рекомендуемый контракт этого
adapter: project access token с read_api + read_repository и достаточным read role;
реальный scope/license/edition проверяются на целевом instance. Deploy-token-only
flow и GitLab OIDC CI token exchange пока не реализованы.

API использует PRIVATE-TOKEN header, отключает redirects/proxy inheritance и
ограничивает response bytes/time. Git fetch получает HTTP Basic header через
изолированный GIT_CONFIG_* environment, не URL, argv или persisted git config.
Env Git-процессов не содержит DB/S3/OIDC/global secrets. В scanner profiles,
Temporal history, report artifacts и browser токен не попадает. HTTP разрешён
только по явному dev flag и только 127.0.0.1/::1 для protocol fixture; обычный
операторский CLI принимает HTTPS.

## Worker и export

services.fetcher — отдельный доверенный процесс control plane; PostgreSQL queue
перед созданием ScanRun. Это не новый Temporal workflow. После успешного импорта
используется существующий Temporal/legacy scan flow, четыре adapters не заменяются.

queued → resolving → fetching → processing → completed; failed/cancelled terminal.
Claim — row lock/skip_locked; 180 секунд на исполнение. Restart/interruption не
объявляется успехом: stale import становится failed, UI предлагает новую попытку.
Нет скрытого retry или второго run на один import. Перед сохранением проверяются
status/deadline, connection revision/current scope и текущие права actor. Cancel
и поздний worker не могут создать run после отзыва. Сохранение snapshot origin,
run, import completion и audit — транзакционно; ошибка откатывает metadata и
удаляет новый blob. Жёсткое падение процесса может оставлять orphan blobs до cleanup.

Fetch: git init и shallow fetch **конкретного SHA**, rev-parse сверяется с ним.
Никаких fallback на двигающийся ref. Credentials существуют только в fetch phase.
Checkout, build, dependency install и hooks не выполняются. Не используется
`git archive`: он мог бы исключить файлы через export-ignore. ls-tree + cat-file
экспортируют исходные blobs в ZIP_STORED с сохранением путей/байтов; snapshot
проходит существующий inspect_zip. Метаданные .git не входят в snapshot.

Symlinks/special modes/submodules/LFS pointers отклоняются явно, не удаляются
незаметно и не считаются complete coverage. Git fetch: 90s и 512 MiB directory
budget; полный source snapshot до 250 MiB, общий import deadline 180s. Export
может использовать дополнительное место под ZIP/blob; большой monorepo требует
отдельного профиля/проработки, лимиты не снимаются ради успешного теста.

## Identity и gate

SourceSnapshot.origin фиксирует instance URL, remote project ID, path/web URL,
ref, commit SHA и tree SHA. SHA256 ZIP продолжает связывать реальные bytes.
Observation provenance получает flattened git identity. Immutable blob/commit
links в UI не указывают на latest branch; ссылки на файл показываются только
для source-readable file findings, не для SCA component paths.

GitLab source выбирает отдельную сохранённую policy static-gitlab-v1. Она сохраняет
те же четыре mandatory scanners/thresholds/freshness, проверяет наличие source
identity и хранит её в evaluation inputs. ZIP policy и исторические evaluations
не переписываются. Это **commit-bound analysis verdict**, не CI-bound release
permission: pipeline/MR/project claims от GitLab CI ещё не проверяются, нет
service token, webhook processing, protected template или merge enforcement.

## UX

Scanning: ZIP/GitLab source tabs. Для отсутствующей configuration показано
объяснение и следующий шаг администратора. Для approved binding — «Проверить и
подключить», default branch/languages/scope, optional expected SHA. Импорт виден
как durable стадии с отменой и диагностикой; completed ведёт к обычному RunPage.
RunPage/Home/Portfolio/Gate показывают GitLab ref/SHA; evidence ведёт на immutable
commit. DAST/custom scanner/ruleset controls не выдаются за готовые.

## Проверка и источники

Unit использует настоящий Git client + git-http-backend fixture: ref movement,
точный SHA, export-ignore, symlink/LFS rejection. PostgreSQL/API покрывают roles,
ref scope, idempotency, config revocation, connection change, cancel/late completion,
stale imports, source-bound gate и отсутствие secrets в публичных metadata.

Opt-in tests/e2e/gitlab_fixture_runtime.py создаёт временный loopback protocol
fixture и отдельный demo project, выполняет настоящий worker → Git fetch → S3 →
четыре real scanners → UI → gate. Fixture settings удаляются в finally; этот
результат не принимает GitLab version/edition/enforcement. Evidence отдельно
содержит real_gitlab_server:false. Исторические demo source links могут вести на
уже остановленный fixture, metadata/results при этом сохранены.

Проверенные первичные контракты (2026-11-18):
- [GitLab Branches API](https://docs.gitlab.com/api/branches/).
- [GitLab Projects API и languages](https://docs.gitlab.com/api/projects/).
- [GitLab project access token authentication](https://docs.gitlab.com/user/project/settings/project_access_tokens/).
