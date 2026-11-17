# Текущий foundation runtime

Данные и private config в .local, в Git не добавляются. Текущие локальные процессы:
PostgreSQL5432; Keycloak8180; SeaweedFS S3 8333; API8000/UI5173; Lima Linux runner.

После остановки машины (каждый долгоживущий process — в отдельном терминале):

```sh
.local/postgres/bin/pg_ctl -D .local/pgdata -l .local/postgres.log -o '-h 127.0.0.1 -p 5432 -k /private/tmp' start
.venv/bin/python infra/dev/serve_storage.py
.venv/bin/python infra/dev/serve_keycloak.py
.venv/bin/python infra/dev/serve.py
.venv/bin/python infra/dev/resume_vm.py
```

Открыть http://127.0.0.1:5173 → «Войти через единый вход». Аккаунты developer,
viewer, owner; demo-пароль в .local/dev-env.json. Owner создаёт проекты/группы и
назначает роли. Не пересылать файл конфигурации: кроме demo-пароля там service secrets.
OIDC-only не принимает старый password endpoint или local-login sessions.

Новый checkout требует uv/pnpm dependencies и подготовки локальных инструментов
по local-development.md/linux-vm.md. Для Identity/S3:

```sh
.venv/bin/python infra/dev/install_oidc_tools.py
.venv/bin/python infra/dev/install_storage_tools.py
.venv/bin/python apps/api/manage.py migrate
.venv/bin/python infra/dev/configure_oidc.py
.venv/bin/python infra/dev/configure_storage.py
```

configure scripts создают только private dev config. Они не включают S3 cutover
автоматически. После старта S3 выполнить migrate_artifacts_s3.py; при всех совпавших
SHA256 установить APPSEC_STORAGE_BACKEND=s3 в private config и restart control plane.
Оригиналы в .local/artifacts сохраняются. Не удалять их до отдельного решения о
retention/rollback. При откате с S3 учесть, что новые S3-only objects требуют
обратного переноса; автоматического fallback на неполный local store нет.

Проверки:

```sh
sh infra/dev/check.sh --offline
sh infra/dev/check.sh --postgres
APPSEC_REAL_E2E=1 pnpm --filter @appsec/web exec playwright test projects.spec.ts stage0.spec.ts
APPSEC_SSE_E2E=1 pnpm --filter @appsec/web exec playwright test events.spec.ts
.venv/bin/python tests/e2e/restart_verify.py
.venv/bin/python infra/dev/verify_s3_run.py
```

Для pnpm добавить локальные node/pnpm bin в PATH, а для Playwright установить
PLAYWRIGHT_BROWSERS_PATH=$PWD/.local/browsers. В tests fixtures auth/storage/profile
явно изолированы от рабочего OIDC/S3 окружения. Тестовые credentials не production.
S3 raw downloads проходят только через API project/source authorization;
анонимный прямой GET8333 проверен403, перезапись immutable key —412.

Lifecycle automation, HA, at-rest/backup guarantees и production deployment не
заявлены. GitLab ещё не подключён: нужны согласованный instance, версия/редакция
и тестовый проект; токен вводится через защищённую настройку, не в чат.
