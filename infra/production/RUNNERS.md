# Изолированные исполнители

Control plane установлен командой `./devard deploy`. Для выполнения анализа
нужно подключить исполнителей и реальные профили. В архив включены все адаптеры;
неподготовленный scanner не выдаёт фиктивный успешный результат.

## SAST / SCA / Secrets

На отдельном Linux runner установить Python 3.12, rootless Podman, cgroup v2,
seccomp и subuid/subgid для выделенного непривилегированного пользователя.
Не использовать API runtime.json или PostgreSQL credential на этом runner.

1. Распаковать тот же релиз в `/opt/devard`.
2. От имени runner создать venv и установить зависимости:
   `python3 -m venv .venv && .venv/bin/pip install --require-hashes -r requirements.production.txt`.
3. В ASOC откройте проект → «Исполнители» →
   «Подключить runner по одноразовому токену». Укажите имя и разрешённые сканеры.
   Токен действует 15 минут. Регистрация и допуск — отдельные этапы; перед запуском
   проверьте, что уполномоченный участник допустил runner. На исполнителе выполните:
   `.venv/bin/python -m services.runner.register --api https://DOMAIN`.
   Введите токен в скрытом запросе. Постоянная учётная запись будет сохранена в
   `~/.config/devard/identities.json` с правами 0600; существующий файл не перезаписывается.
   Токен подключения используется один раз и не является постоянным credential.
   Его можно отозвать в UI до обмена; уже подключённый runner отзывается отдельно.
   При утрате ответа на обмен выпустите новый токен и отзовите ненужную запись.
4. Подготовить `profile.json`: pinned Semgrep profile + `additional_scanners`
   для Gitleaks/Syft/Grype/Trivy/OSV/Checkov, закреплённые правила, базы и их hashes.
   Платформа образов должна совпадать с архитектурой runner. Переносить ARM64 digest
   на x86_64 без перепроверки нельзя. Серверные profile paths задаются в
   `/var/lib/devard/runtime/runtime.json`, mounted пути внутри `/runtime`.
5. Скопировать `devard-runner.service` в `~/.config/systemd/user/`, заменить API
   domain, включить `loginctl enable-linger USER`, затем
   `systemctl --user enable --now devard-runner`.

Preflight исполнителя проверяет rootless/cgroup/seccomp. Не обходить проверки
флагом privileged. Для DAST использовать отдельную runner identity и сеть, а не
выдавать статическому runner неограниченный доступ к корпоративным адресам.

## DAST

Entrypoint: `python -m services.dast --api https://DOMAIN --identity /private/dast-identity.json`.
Изолированная сеть, images/rules и authorisation bindings готовятся администратором.
Пользователь отправляет заявку, Security Approver разрешает scope, затем runner
проверяет подключение. Локальные Docker-стенды и существующие окружения используют
тот же механизм согласования. Общий host Docker socket API не передаётся.

## CodeQL / Sonar

CodeQL: `python apps/api/manage.py personal_codeql_worker --bundle /private/codeql-bundle.tar.gz --context DEDICATED-ENGINE`.
Sonar worker: `python -m services.sonar --config /private/sonar-worker.json`.
Эти текущие обработчики используют Django/storage backend, поэтому им необходим
защищённый доступ к control-plane зависимостям. Они не включены в compose API с
доступом к его host Docker daemon. Размещать на отдельной доверенной машине или
выделенном исполнительном контуре с защищённым engine, сетевой политикой и
секретами минимального объёма. Для CodeQL нужны CLI и toolchains всех используемых
языков, для Sonar — реальный SonarQube и корректные build profiles.

GitLab CI templates/scripts находятся в `integrations/gitlab`. После подключения
проверить полный pipeline, отказ каждого обязательного движка, точный SHA и Gate.
Этот пакет не устанавливает GitLab, не выдаёт лицензии и не настраивает чужой SSO.
