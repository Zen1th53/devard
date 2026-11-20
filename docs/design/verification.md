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

## Merge admission / Hold verification — 2026-11-19

151 PostgreSQL integration + 68 unit tests (219 total), 6 frontend tests, TS/Vite
build, OpenAPI validation/generated DTO check, Ruff, migration drift and diff checks
passed. Added separate-connection hook/Project-lock ordering and concurrent Hold
checks, audit/DB commit-loss recovery, no blind timeout retry, malformed HMAC/nonce/
parents/bot requests and freshness/trust/policy rejection tests. Scanner successes
are fixture states only in integration tests; real scanner claims use runtime E2E.

Real GitLab CE MR !6: pipelines 53 and 54 passed all four scanners; direct native
merge denied, temporary expiry probe restored afterward, wrong SHA and Hold denied,
release did not revive the old gate, fresh pipeline succeeded, relay outage denied
merge, then broker merge succeeded with receipt/SHA match. Evidence:
`.local/evidence/gitlab-merge.json`. Thirty-eight saved gates replay identically;
no unresolved merge attempts remain. GitLab healthy, Runner/relay running, target
push=0/merge=40, source and merge credential configs separate.

Four browser scenarios passed: explicit independent approval role/Hold create and
release reasons/history (desktop/mobile), actual merge receipt/configuration
(desktop/mobile), OIDC trust plus historical gate provenance/effective status, and
workspace regression. The Hold browser test verified self-grant returns 403 and
used a separate SSO user; temporary approval membership was removed afterward.
Original specification and native README/instruction files were not changed.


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
