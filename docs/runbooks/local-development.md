# Локальный стенд этапа 0

Выполнены backend, UI и код runner/adapter. Реальный Linux/Semgrep E2E на этом стенде выполнен; независимое принятие H1 ещё
не подтверждено. Без verified scanner profile задания остаются pending/blocked.

Нужны Python 3.12, uv 0.13.8, Node 22.23.3, pnpm 10.22.0 и PostgreSQL.
Из корня (пакеты/VM bootstrap автоматически не устанавливает):

```sh
uv sync --locked --python 3.12
pnpm install --frozen-lockfile
.venv/bin/python infra/dev/bootstrap.py
.venv/bin/python infra/dev/serve.py
```

В другом терминале выполнить `.venv/bin/python infra/dev/resume_vm.py` для
одобренной VM и runner. Открыть http://127.0.0.1:5173. Seed создаёт Python demo и пользователей developer,
viewer. Общий локальный demo-пароль лежит в .local/dev-env.json (0600), там же
случайные Django session secret и runner token. Не коммитить и не передавать файл
браузеру. Существующие пароли bootstrap не меняет. ZIP для ручной проверки:
.local/vulnerable.zip. Он содержит намеренно уязвимый Python, который не исполняется.

В этом workspace уже скачаны локальные инструменты:
.local/tools/bin/uv, .local/node-v22.23.3-darwin-arm64/bin/node,
.local/frontend-tools/node_modules/.bin/pnpm. Supervisor добавляет их в PATH.
Переносимый PostgreSQL хранится в .local/postgres; данные в .local/pgdata:

```sh
.local/postgres/bin/pg_ctl -D .local/pgdata -l .local/postgres.log -o '-h 127.0.0.1 -p 5432 -k /private/tmp' start
# Остановка только этой локальной БД:
.local/postgres/bin/pg_ctl -D .local/pgdata stop
```

Это local-only trust auth PostgreSQL на loopback; для общедоступного окружения
нужна другая конфигурация. SQLite fallback отсутствует. Альтернатива на Linux —
infra/dev/compose.yaml с verified POSTGRES_IMAGE digest и локальным паролем.
Пример digest и platforms — infra/dev/images.json (ещё не runtime verified).

```sh
sh infra/dev/check.sh --offline
sh infra/dev/check.sh --postgres
pnpm build
pnpm test:web
# После playwright install chromium в каталог проекта:
PLAYWRIGHT_BROWSERS_PATH="$PWD/.local/browsers" pnpm --filter @appsec/web exec playwright test
```

--postgres требует применённых миграций и права CREATE DATABASE для pytest.
Браузерный тест без APPSEC_REAL_E2E проверяет pending/cancel, не scanner success.
Для реального E2E нужны Linux runner по runner.md, APPSEC_SCANNER_PROFILE,
APPSEC_REAL_E2E=1 и APPSEC_CONTROL_PLANE_RESTART — доверенная команда supervisor,
которая действительно перезапускает control plane. Выполнить
sh infra/dev/check.sh --real-e2e на интеграционном Linux-host. Скрипт требует
real runtime recovery, текущий run/finding в UI и durable reread после restart.
Evidence в .local/evidence; её должен независимо проверить владелец/верификатор
на том же исходном снимке. Наличие файлов evidence само по себе не означает H1 PASS.

Ctrl+C останавливает API/UI/reaper supervisor. PostgreSQL останавливается отдельно;
findings и snapshots переживают перезапуск. Файлы в .local/artifacts:
quarantine, snapshots, reports. Production backup/restore/retention automation —
этап 5. Локальный стенд не публиковать в общедоступную сеть.
