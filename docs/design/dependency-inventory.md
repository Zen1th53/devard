# Зависимости и проверенность

Python 3.12.16 локально; Django 5.2.19, DRF 3.16.1, psycopg 3.3.9,
uvicorn 0.54.0 — точные транзитивные версии в uv.lock.
Node 22.23.3 darwin-arm64 проверен SHA256 официального SHASUMS256.txt:
23b25245dcfb9af7262f8ff142e9e2e0af025368117329e7a7458a51e5922f53.
pnpm 10.22.0; React/Vite/TypeScript/TanStack/Router — pnpm-lock.yaml.
Переносимый PostgreSQL 17.12 из Zonky Maven artifact darwin-arm64v8:
31fcf0b329fa909e050c1bc615bdb0fd6180add1043c2612f5acd5a086449c0b.
Он использован только для локального PostgreSQL-тестирования, не production image.

Лицензии прямых библиотек: Django/DRF — BSD; psycopg — LGPL;
uvicorn/React/Vite/TypeScript/TanStack/Router — проверить notices пакетов перед
распространением. Inventory не является юридическим заключением.
Semgrep engine/image/license/platform ещё не выбраны и не проверены runtime;
CodeQL выключен. Собственный rules.yaml — MIT (разрешены use/copy/modify/distribute,
предоставляется AS IS без гарантий); оригинальные fixtures безопасны только как
данные, vulnerable.py не исполнять.

Нет latest и нет registry rules в заданиях. Обновления lockfiles только отдельным
изменением с backend/frontend tests и scanner runtime smoke на новом digest.
Container images Compose задаются через env только digest references, фиксируются
на конкретном стенде после проверки platform/API; непроверенные digest не выдуманы.

Источники: [Node releases](https://nodejs.org/dist/v22.23.3/SHASUMS256.txt),
[Zonky binaries](https://github.com/zonkyio/embedded-postgres-binaries),
[Podman timeout](https://docs.podman.io/en/stable/markdown/podman-run.1.html#timeout-seconds).
