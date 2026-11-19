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
