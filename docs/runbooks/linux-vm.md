# Локальная Linux VM этапа 0

Владелец разрешил создание VM. Lima 2.3.0 VZ и диск в .local/lima, host binary
в .local/vm-tools. Ubuntu image и Lima hash закреплены; guest source snapshot
.local/vm-source монтируется read-only как /workspace. В snapshot нет локальных
секретов/VM disks/caches. Lima download cache на macOS — ~/Library/Caches/lima.

```sh
.venv/bin/python infra/dev/sync_vm_source.py
LIMA_HOME="$PWD/.local/lima" .local/vm-tools/bin/limactl start appsec
LIMA_HOME="$PWD/.local/lima" .local/vm-tools/bin/limactl shell --workdir=/workspace appsec -- podman info
```

После запуска API/UI текущий стенд возобновляется командой:

```sh
.venv/bin/python infra/dev/resume_vm.py
```

Она обновляет read-only source snapshot, восстанавливает SSH tunnel и перезапускает
user-service runner. Выполнять между scans: restart прерывает активную попытку.

Guest установлены Podman 4.9.3/conmon 2.1.10/crun 1.14.1 и Python 3.12.3.
Профиль .local/scanner-profile.json содержит Semgrep 1.145.0 linux/arm64 и digest.
API читает его через .local/dev-env.json. Runner credential — отдельный 0600
runner-env.json; session/DB secrets в guest не копировать.

Runner использует loopback SSH reverse-forward, API не открывается в LAN:

```sh
ssh -F .local/lima/appsec/ssh.config -o ExitOnForwardFailure=yes -R 18000:127.0.0.1:8000 -N lima-appsec
```

После restart VM восстановить tunnel. Service template infra/dev/appsec-runner.service
ставится в guest user systemd; профиль и runner-only token — в ~/.config/appsec
с правами 0600 для token. Включить `systemctl --user enable --now appsec-runner`.
Файлы в /tmp, используемые recovery script, копируются отдельно в этот local demo
стенд. Service restart запускает startup reaper; автоматического retry attempt нет.

Для M2: остановить service, создать `.venv/bin/python infra/dev/create_recovery_run.py`,
затем `.venv/bin/python infra/dev/vm_recovery.py`. Скрипт запускает реальный контейнер,
роняет родительский runner, читает реальные cgroup/proc/net/mount limits, ждёт
conmon timeout, выполняет startup reaper, ждёт естественного истечения 60s lease
и проверяет HTTP 409 на позднем finalize той же attempt. Это не fixture report.
После проверки снова запустить runner service.

Для H1: APPSEC_REAL_E2E=1 + browser test на host; затем
APPSEC_CONTROL_PLANE_RESTART='.venv/bin/python infra/dev/restart_control_plane.py'
перед `.venv/bin/python tests/e2e/restart_verify.py`. Supervisor действительно
меняет API/orchestrator PIDs; finding читается после новой сессии из PostgreSQL.
Независимая проверка source snapshot остаётся отдельным условием принятия.

```sh
LIMA_HOME="$PWD/.local/lima" .local/vm-tools/bin/limactl stop appsec
```

Остановка сохраняет диск/данные. Удаление VM автоматически не выполняется.
