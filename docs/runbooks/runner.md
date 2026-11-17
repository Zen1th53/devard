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
