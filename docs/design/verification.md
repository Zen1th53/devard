# Проверка этапа 0

Стенд: macOS ARM64 control plane/PostgreSQL 17.12; Ubuntu 24.04 ARM64 в Lima 2.3.0
VZ, Podman 4.9.3, conmon 2.1.10, crun 1.14.1. Исходное ТЗ не изменено.

| Проверка | Результат |
|---|---|
| JSON Schema Draft 2020-12 / OpenAPI 3.1 / generated TS consistency | PASS |
| ZIP/parser/ASGI body/runtime-policy unit tests | 16 PASS |
| PostgreSQL auth/CSRF/idempotency/finalize/fencing/source/line-shift/idle lease | 10 PASS |
| Django system check/migrations/Ruff | PASS |
| TypeScript + Vite production build / Vitest | PASS / 1 PASS |
| Playwright login/upload/pending/cancel/Viewer | PASS до включения runtime |
| Playwright ZIP → реальный Semgrep → finding → UI, explicit OSS-only | PASS |
| Real crash → conmon timeout → startup reaper → late finalize той же attempt | PASS |
| Реальные cgroup/seccomp/UID/capabilities/network/rootfs/output limits | PASS |
| Control-plane restart + durable finding read | Проверять latest .local/evidence/restart.json |
| Независимая current-source проверка | Статус и source SHA256 в .local/evidence/independent-review.md |

Реальные resource values: UID 1000, NoNewPrivs=1, Seccomp=2, CapEff=0,
memory.max=1073741824, pids.max=128, cpu.max=100000 100000, interfaces=[lo],
rootfs read-only, output tmpfs=25165824 bytes. При падении launcher контейнер
остановился около 7.5s по runtime timeout. После startup reaper container/workspace
отсутствуют; после естественного истечения lease поздний finalize вернул HTTP 409.

Runtime выявил и помог исправить: version-check в bootstrap; пустой idle lease
(теперь 204); потерю tmpfs report при завершении контейнера. Trusted collection
wrapper удерживает tmpfs до collect; общий conmon timeout сохраняется. Общий
upstream image содержит Pro-компоненты, поэтому --oss-only обязателен, parser
проверяет engine_requested/engine_kind=OSS. Правила собственные, registry не нужен.

Команды: ../runbooks/local-development.md, ../runbooks/linux-vm.md.
Evidence с run/attempt IDs, resource values, screenshot, source SHA256 и
restart PID/generation находится в .local/evidence (не коммитится, не содержит
credentials). Fixture reports не используются как результаты demo scan.
CI подготовлен, удалённо не запускался. Независимая fresh-context same-provider
проверка выполняется отдельно от автора; её итог и границы действуют только для
source SHA256 из .local/evidence/independent-review.md. Это не cross-provider review.
Автоматические проверки автора сами по себе не означают принятия H1.
