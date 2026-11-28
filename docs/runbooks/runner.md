# Подключение Linux runner

Этап 0 требует non-root Linux, Podman с cgroup v2 и поддержкой --timeout.
API не имеет доступа к engine. Scanner не получает DB/runner credentials.
Установка Linux/Podman — отдельное действие владельца, не часть bootstrap.

1. Проверить лицензию выбранного Semgrep CE engine. Собственные rules.yaml — MIT;
registry rules не используются. Выбрать image tag для проверки, разрешить его в
immutable digest и проверить архитектуру. Не использовать latest.
2. На runner явно загрузить image@sha256:digest через podman pull. Во время задания
pull=never. Затем выполнить (из repo, в Python 3.12):

```sh
python infra/dev/verify_profile.py --image IMAGE_AT_DIGEST --platform linux/amd64 --license-reviewed --output .local/scanner-profile.json
```

3. Один и тот же файл скопировать в control plane и runner. Задать
APPSEC_SCANNER_PROFILE абсолютным путём в окружении API; перезапустить API.
Старые pending runs автоматически не включаются: создать новый run.
4. APPSEC_RUNNER_TOKEN должен совпадать с API. Для локального стенда он хранится
в .local/dev-env.json (0600); передать runner через environment, не через argv.
Для remote API использовать HTTPS с действительным сертификатом. Не отключать TLS.

```sh
python -m services.runner --api https://CONTROL_PLANE --profile .local/scanner-profile.json --workspace .local/runner --runner-id linux-static-1
```

Один процесс на workspace (flock). Startup reaper удаляет оставшиеся контейнеры
только своего owner label; periodic reaper останавливает expired containers.
Runtime timeout conmon не зависит от Python. При потере API heartbeat scanner
останавливается, поздний callback rejected; автоматического retry нет.
Input/rules скачиваются по job capability и проверяются SHA256. Scanner пишет в
ограниченный tmpfs output, stdout не сохраняется. Raw report требует source:read.

Обязательная реальная проверка: ресурсы/cgroup/seccomp/no-network, kill runner →
hard timeout → restart/reap → late finalize 409. Policy unit test проверяет лишь
argv и не доказывает runtime enforcement. На текущем стенде эти сценарии выполнены
в Linux VM; независимые результаты и проверенный source SHA256 — в
.local/evidence/independent-review.md. Порядок повторения — linux-vm.md.

## Project-scoped identities — current configuration

The shared APPSEC_RUNNER_TOKEN is now a migration-only bootstrap. Ordinary runtime
uses one credential per project identity; the API defaults to rejecting bootstrap.
Home → «Исполнители анализа» allows project Maintainer/Owner to register, rotate and
revoke a runner with explicit scanner capabilities. A credential appears once and
must be transferred through a protected channel into runner-only configuration.
Rotation/revoke interrupts current attempts; retry is bounded by the job budget.

Local stand enrollment (authorized project scopes only, no secret output):

```sh
.venv/bin/python infra/dev/enroll_runners.py --actor owner
.venv/bin/python infra/dev/resume_vm.py
```

The helper maintains mode0600 `.local/runner-identities.json`. resume_vm copies it
into the private guest runner environment and uses APPSEC_RUNNER_IDENTITIES_JSON.
It does not copy control-plane, S3, GitLab or SSO credentials. Use `--project UUID`
to limit a helper invocation; credentials for other previously enrolled projects
are retained. New projects require explicit enrollment and daemon config update.

Manifest format (the actual token is generated once by the API): a JSON array of
objects with `id` (runner UUID), `token`, and `scanners`. IDs and revisions are
server-bound; `--runner-id` does not change project authority. Never put this
manifest in a repository, project snapshot, CI artifact or command argument.

The current local daemon has enrolled project credentials and
APPSEC_RUNNER_ALLOW_LEGACY_BOOTSTRAP=0. If a migration temporarily enables the flag,
no project with any registry record can use shared bootstrap, including after all
its identities are revoked. Re-enroll a new identity to recover a revoked runner.

Before running restore/recovery tests that create a new project, enroll that
project explicitly. A queued job without an eligible active runner is expected and
must not be worked around by restoring global bootstrap.

## Пулы исполнителей: администрирование и согласование

В меню пользователя откройте **Администрирование ASOC → Исполнители и пулы**.
Этот раздел доступен системному администратору. Owner организации не получает
глобального управления инфраструктурой.

1. Создайте пул с понятным именем, назначением и сетевой зоной.
2. Выберите область: отдельные проекты; группа с подгруппами; вся система.
   Новые проекты группы и системы наследуют доступ к соответствующему пулу.
3. Выберите доступные сканеры. Для DAST добавьте подготовленные политики проектов.
   Имя сетевой зоны служит описанием; ограничения адресов реально применяет шлюз.
4. В карточке пула подключите исполнителя одноразовым токеном. Опорный проект
   регистрации нужен для учёта; доступ определяется областью пула, а не только им.
   Токен действует 15 минут, используется один раз и не хранится открытым в БД.
5. Запустите подготовленную службу на машине с нужными образами и правилами.
   Регистрация не устанавливает инструменты. В карточке появится последний контакт.

Согласующий в проекте выбирает политику и совместимый пул/сетевую зону. Машина
выбирается при получении задания свободным подходящим исполнителем. Пустой или
приостановленный пул не мешает согласовать цель: проверка останется в очереди.
Пользователь не выбирает инфраструктуру при отправке заявки. Он видит решение,
готовность подключения и понятное состояние ожидания. Отказ требует причины,
но не требует подготовленного runner или политики. Самосогласование запрещено.

Пулы статического анализа, Sonar и DAST используют зарегистрированные идентичности,
область доступа, лимит параллельных задач и паузу. Для CodeQL CI специализированный
worker также поддерживает эту идентичность:

```sh
python -m services.runner.register --api https://devard.example --output /secure/codeql-identity.json
python apps/api/manage.py personal_codeql_worker --identity-file /secure/codeql-identity.json --bundle /opt/codeql/bundle.tar.gz --context scanner-runtime
```

CodeQL worker по-прежнему требует свою подготовленную среду и серверные настройки
доступа CodeQL. Это доверенная служба с доступом к control-plane, не универсальный
удалённый HTTP runner. Старый глобальный CodeQL CI worker не забирает проекты,
переданные CodeQL-пулу, даже когда пул приостановлен. Старый персональный режим
CodeQL остаётся отдельным режимом; с `--identity-file` он не запускается.

Пауза прекращает выдачу новых задач; уже выданные capabilities остаются действующими
до завершения, отмены или срока действия. Отзыв/ротация прерывают задания и закрывают
старые capabilities. Запись отозванного исполнителя сохраняется для истории;
инфраструктура и файлы на его машине автоматически не удаляются. Перенос между
пулами запрещён для занятого исполнителя и исполнителя закреплённого окружения.

Область и список политик пула неизменяемы через API: для другой области создайте
новый пул и явно измените окружение с повторным согласованием. Регистрация нового
исполнителя в прежнем пуле не расширяет область согласованной цели. Каждый запуск
проверяет текущую авторизацию. После отзыва исполнителя, выполнившего проверку
подключения, потребуется новая проверка другим исполнителем.

Для существующего стенда другой участник пула создаёт такой же однозначно
ограниченный шлюз на своей машине перед сканированием. Локальный Docker-стенд
остаётся закреплённым за машиной с его контейнерами. Автоматическое перемещение
контейнеров приложения между хостами не выполняется.

Проверки: `tests/integration/test_runner_pools.py`,
`tests/unit/test_pool_dast_provision.py`, `tests/e2e/runner-pools.spec.ts`.


## Обновление модели допуска — 28 ноября 2026

Приоритет над описанием общих пулов выше имеет проектная регистрация: один credential
обслуживает только свой проект. Создание новых общих пулов отключено. Зарегистрируйте
отдельную идентичность в каждом нужном проекте; существующие cross-project назначения
больше не дают права на получение заданий.

Одноразовый токен может выпустить Developer. После обмена запись ожидает допуска
Maintainer/Owner/администратора в разделе проекта «Исполнители». Обычный static worker
сообщает присутствие через `/internal/runner/connection` и ждёт допуска без получения
исходников. Остальные службы до допуска получают отказ при запросе задания.
Ротация/отзыв, ограничения scanner capabilities и журнал попыток сохраняются.

Миграция 0051 сохраняет доверие ранее зарегистрированных управляемых машин. Новые
записи по умолчанию pending. Перед выпуском проверьте мигрированный список допусков,
конкретные scanner profiles и реальные тестовые запуски на своём стенде.

## DAST batches and approval settings

Project Scanning → Dynamic Analysis accepts multiple selected scanners. The API
`POST /projects/{id}/dast/batches` takes `target_id` and `checks` (1–10 scanner/mode
objects) with an `Idempotency-Key`. Creation is atomic. Reusing a key with another
payload returns 409. Runs expose `batch_id` and `batch_position`; cancellation uses
`POST /projects/{id}/dast/batches/{batch_id}/cancel`.

Workers lease one run at a time for the same project/network binding. A terminal
failure or partial result permits the next independent check; it never counts as
complete coverage. Approval revocation and runner admission still fence execution.
Target `scan_options` freeze active time budgets, ZAP intensity and Nuclei groups.
A launch can narrow these settings but cannot exceed them. ZAP receives the selected
attack strength; the shared HTTP boundary continues to enforce scope and RPS.

Infrastructure is managed at the project infrastructure page through structured
fields, including immutable scanner images/rules, CIDRs, CA, build profiles and
HTTPS deployment probes. Existing versions and historical results remain intact.

The local-only `tests/e2e/dast_batch_runtime.py` uses the configured owned acceptance
fixture and registered workers. It tests independent approval, connection check,
six sequential checks, negative launch limits, and records private runtime evidence
under `.local/evidence`. Active checks are deliberately bounded to 30 seconds and
must retain partial coverage when they do not finish. Do not treat this smoke test
as full scanner coverage or a production certification.
