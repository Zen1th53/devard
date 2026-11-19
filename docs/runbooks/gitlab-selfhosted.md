# Локальный GitLab Self-Managed для приёмки

Отдельный профиль Colima `appsec-gitlab`: Docker, ARM64, 6 CPU, 12 GiB RAM,
70 GiB disk. VM сканеров `appsec` остаётся отдельной. Default Docker context
не переключается. Все команды выполнять из корня репозитория.

```sh
colima start appsec-gitlab --cpus 6 --memory 12 --disk 70 --vm-type vz --activate=false
caffeinate -diu -t 14400 .venv/bin/python infra/dev/gitlab/install.py --host-download
.venv/bin/python infra/dev/gitlab/tunnel.py
```

`install.py` использует официальный GitLab CE, GitLab Runner и Python runtime.
Первоначальные теги разрешаются в ARM64 manifest digest; OCI blobs проверяются
по SHA256. Закреплённые образы и локальные версии сохраняются в
`.local/gitlab-selfhosted/images.json`. Вариант `--host-download` импортирует
проверенный OCI archive через Docker API, обходя медленную загрузку из VM.
Повторный запуск без этого флага использует сохранённые image refs, без
автоматического обновления GitLab. Обновления требуют отдельной процедуры.

Compose: `infra/dev/gitlab/compose.yaml`. GitLab публикуется только как
`http://127.0.0.1:8929`. Это локальная HTTP-приёмка с явными loopback opt-ins,
не production TLS deployment. SMTP, публичный DNS и внешние callback не настроены.

GitLab config/log/data и Runner config — named Docker volumes, переживают restart.
Runner manager имеет доступ к Docker socket только в отдельной VM. CI job не
получает этот socket: Docker executor, privileged=false, CPU/RAM limits. Network
host используется только для локального HTTP-стенда. Guest loopback:18000
соединяется SSH tunnel с host-only AppSec API:8000; API в LAN не открывается.

Однократный bootstrap нового стенда:

```sh
caffeinate -diu -t 14400 .venv/bin/python infra/dev/gitlab/bootstrap.py
```

Он создаёт приватный тестовый GitLab project и AppSec project. Bootstrap admin PAT,
root password, project-scoped read-only source token и последующие CI credentials
хранятся только в `.local/gitlab-selfhosted/secrets.json` (0600). Не отправлять этот
файл в Git, чат или artifacts. Username GitLab — `root`; password берётся локально
из указанного файла. Scope source token: read_api + read_repository, Developer;
root PAT не передаётся AppSec fetcher или CI job.

В UI bootstrap-сценарий подключает настоящий GitLab и выдаёт CI service token:

```sh
export PATH=$PWD/.local/frontend-tools/node_modules/.bin:$PWD/.local/node-v22.23.3-darwin-arm64/bin:$PATH
export PLAYWRIGHT_BROWSERS_PATH=$PWD/.local/browsers
APPSEC_GITLAB_SELFHOSTED_E2E=1 pnpm --filter @appsec/web exec playwright test gitlab-selfhosted.spec.ts --grep 'connect and issue'
caffeinate -diu -t 14400 .venv/bin/python tests/e2e/gitlab_selfhosted_runtime.py
APPSEC_GITLAB_SELFHOSTED_VERIFY=1 pnpm --filter @appsec/web exec playwright test gitlab-selfhosted.spec.ts --grep 'inspect actual'
```

Результаты и реальные pipeline/run/gate IDs: `.local/evidence/gitlab-selfhosted.json`.
Отрицательные сценарии выполняются только в выделенном test project. Наличие job
и allow_failure:false сами по себе не означают защиту от удаления CI config или
замены клиента. Фактическая проверка этой границы записывается отдельно; MR/tag/fork,
OIDC exchange, runner service identities и policy hold не выдаются за реализованные.

Остановка с сохранением данных:

```sh
colima stop appsec-gitlab
```

После возобновления повторить `tunnel.py`. Не выполнять `down --volumes` и не удалять
профиль, если нужно сохранить репозитории, пароли и историю pipelines.

Фактическая приёмка: GitLab CE 19.5.6, fail pipeline 2, clean pipeline 3,
финальный clean pipeline 10 после rotation. Source token revoke → 503; source
rotation → old CI identity 401; новый token → pass. GitLab и AppSec restart прошли.

Дополнительные opt-in проверки (только выделенный test project):

```sh
caffeinate -diu -t 14400 .venv/bin/python tests/e2e/gitlab_selfhosted_boundaries.py
caffeinate -diu -t 14400 .venv/bin/python tests/e2e/gitlab_selfhosted_restart.py
```

Boundaries test намеренно создаёт MR с удалённым AppSec job: merge оказался
возможен при зелёном pipeline. После probe он возвращает approved job и безопасный
код, ротирует credentials и получает новый pass. **Mandatory merge enforcement
не принят**; подробности и границы дальнейшей работы — ADR 0016.

## Актуальное продолжение: trusted CI / OIDC / detached MR

После ADR 0017 стенд использует закреплённый внешний CI-файл и GitLab ID token.
Legacy `APPSEC_CI_TOKEN` и прежние AppSec project variables удалены. Старые bearer
acceptance scripts выше описывают исторический срез; они не должны заново включать
bearer fallback для проекта с CITrust. Для OIDC использовать отдельные scripts:

```sh
caffeinate -diu -t 14400 .venv/bin/python tests/e2e/gitlab_oidc_runtime.py
caffeinate -diu -t 14400 .venv/bin/python tests/e2e/gitlab_oidc_mr.py
caffeinate -diu -t 14400 .venv/bin/python tests/e2e/gitlab_oidc_permissions.py
caffeinate -diu -t 14400 .venv/bin/python tests/e2e/gitlab_oidc_skip.py
```

`gitlab_oidc_runtime.py` — setup test, запускать без активных CI jobs: смена trust
инвалидирует прежнюю revision и задаёт новый activation fence. Он создаёт отдельный
публичный policy project без секретов; write остаётся у security owner. GitLab source
credential имеет **read-only** scopes read_api/read_repository и роль Maintainer для
доступа к metadata поля запрета pipeline variable override. AppSec не получает write
scope для source/CI identity validation. Не заменять этот токен bootstrap admin PAT.

Для другого доверенного GitLab-проекта:

```sh
.venv/bin/python integrations/gitlab/trusted_config.py \
  --project PLATFORM_PROJECT_UUID --api-url https://appsec.example \
  --image python@sha256:VERIFIED_64_HEX_DIGEST > /tmp/appsec.yml
```

Проверить runtime image и runner tag (stand default: appsec-local), сохранить файл в
отдельном security project и получить полный commit SHA. Задать source project
`ci_config_path=appsec.yml@security/trusted-ci:FULL_SHA`,
`only_allow_merge_if_pipeline_succeeds=true`, `allow_merge_on_skipped_pipeline=false`,
`ci_pipeline_variables_minimum_override_role=no_one_allowed`. Policy repo должен быть
доступен pipeline users на чтение; права записи им не давать. Файл самодостаточен,
не запускает клиент из source repo и не делает checkout.

В Scanning → GitLab → Доверенная проверка GitLab CI указать тот же pinned path и
разрешённые GitLab Runner IDs, применить trust. Audience фиксирован:
`urn:appsec:ci:<PLATFORM_PROJECT_UUID>`. Обычные bearer CI-токены после этого не
принимаются; pause trust тоже не включает fallback. После credential/connection
rotation заново проверить настройки и обновить trust. Fork, tags, merged-results и
merge trains будут отклонены; source/target refs MR должны входить в allowed scope,
target branch защищена. Stand scope: main + feature/*.

Реальные результаты: удалённый job/подменённый client/shadow module → pipeline 40
fail; исправленный source → 41 pass. MR !3: 42 fail / merge 405, новый SHA → 43 pass /
merge 200. Developer: settings/policy/variables запрещены. `[ci skip]` → skipped
pipeline 46 / merge 405. Evidence: `.local/evidence/gitlab-oidc.json` (без JWT).
Последние pipeline IDs и replay count читаются из этого файла.

Browser проверка:

```sh
APPSEC_GITLAB_OIDC_E2E=1 pnpm --filter @appsec/web exec playwright test gitlab-oidc.spec.ts
```

Граница: нативный GitLab хранит green pipeline после окончания job. Проверка свежести
при отложенном merge, новый hold/revocation после green и release approval требуют
отдельного merge-контроля. Полный production merge/release enforcement не заявлен.

Итоговый проверочный push этой итерации — pipeline 49 pass. Восемь сохранённых
OIDC gate replay совпали. Pipeline 48 подтвердил работу без legacy AppSec secret;
49 также зафиксировал pinned config path в identity snapshot. Live CI-файл
сверен с output текущего генератора. Все pipeline IDs актуальны для этого test project.
