# ADR 0002 — локальный Linux runtime этапа 0

Владелец разрешил локальную VM отдельным «Давай» после запроса разрешения.
Выбран Lima 2.3.0, VZ, Ubuntu 24.04 ARM64 с pinned image hash; 4 CPU/4 GiB/24 GiB.
Lima binary проверен SHA256 официального release. Инструменты и диск VM в .local;
Lima также использует стандартный пользовательский ~/Library/Caches/lima для image
cache (XDG_CACHE_HOME на macOS не управляет этим Go API). Host packages не ставятся.

Guest mount /workspace — read-only snapshot исходников без .local/.venv/.git,
MARSHAL/caches и секретов. Scanner видит лишь отдельный input и rules, не /workspace.
Только runner credential копируется в guest; Django secret/DB password не передаются.
Связь runner→API — loopback через SSH reverse forwarding, не публичный HTTP endpoint.

На Ubuntu 24.04 обнаружены Podman 4.9.3, conmon 2.1.10, crun 1.14.1,
rootless=true, cgroup v2 и delegated cpu/memory/pids, seccompEnabled=true.
Реальная проверка исполнения/timeout и E2E остаются отдельными gates.

Лицензионный basis для локального CE: LICENSE из semgrep v1.145.0 — LGPL 2.1;
собственный rules pack MIT. Не используется Pro, registry rules, SaaS или
распространение engine третьим лицам. Первичные сведения сохранены локально.
[LICENSE](https://github.com/semgrep/semgrep/blob/v1.145.0/LICENSE),
[условия engine](https://semgrep.dev/legal/terms).
Это фиксация технического scope локального прогона, не юридическое заключение
для будущего распространения продукта.

Обнаружено на реальном run: ограниченный container tmpfs исчезает при остановке
контейнера. Trusted Python wrapper запускает только фиксированный Semgrep argv,
пишет exit-code marker и удерживает контейнер до collect. Runner забирает отчёт
до удаления контейнера. Общий conmon timeout ограничивает wrapper и scanner;
stdout/stderr scanner не передаются и не сохраняются.

Общий upstream image включает Pro-компоненты (это видно в OCI labels), поэтому
LGPL basis относится к OSS engine, а не ко всему образу. Прогон явно --oss-only;
parser требует engine_requested=OSS и extra.engine_kind=OSS. В настоящем отчёте
они также проверены. Распространение общего image/Pro не разрешено этой ADR.
