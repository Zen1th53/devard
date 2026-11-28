# SonarScanner.NET: воспроизводимая локальная проверка

Профиль `dotnet-build-v1` выполняет настоящий цикл `begin → dotnet build → end` в изолированном контейнере. Сервер SonarQube принимает отчёт и обрабатывает его в Compute Engine.

На локальном ARM64-стенде проверены .NET SDK 8.0.428 и SonarScanner.NET 10.4.1. Совместимый образ закреплён по полному неизменяемому image ID:

```
sha256:14c9917f5d01a78f3bd74593be5811221ab1491cd4556cdb352299a94e92a290
```

Для воспроизведения нужны запущенный локальный Sonar-стенд, Docker context `colima-appsec-gitlab` и уже подготовленные SDK/Scanner в `.local`. Сборка использует закреплённый базовый образ и не обращается в сеть:

```sh
.venv/bin/python infra/dev/prepare_sonar_dotnet_image.py
.venv/bin/python tests/e2e/sonar_dotnet_runtime.py
```

Первый скрипт записывает контрольные суммы SDK, дерева Scanner и итоговый image ID в `.local/sonar-dotnet-native-build/manifest.json`. Второй создаёт отдельный тестовый Sonar-проект, собирает маленькую C#-библиотеку без внешних NuGet-пакетов и вызывает штатный `services.sonar.scanner`. Секрет анализа не выводится; диагностический лог сохраняется с удалённым токеном.

Подтверждение находится в `.local/evidence/sonar-dotnet-runtime.json`: `compute_engine_status=SUCCESS`, четыре issues, включая одну vulnerability и один bug. Это проверка настоящего executor и Sonar CE. Выбор профиля через API и для CI-ref проверяется интеграционным тестом `test_dotnet_operator_pinned_native_image_selected_for_ui_and_ci`; отдельная проверка полного GitLab CI описана ниже.

## Подключение проверенного образа

Для существующей локальной привязки:

```sh
.venv/bin/python infra/dev/prepare_sonar_dotnet_image.py --register-local
```

Команда обновляет только `submission.dotnet_image` выбранного проекта в `.local/sonar.json` и `dotnet_image` его worker-конфига `.local/sonar-demo/worker.json`. Остальные образы, credentials и привязки сохраняются. В текущем стенде это проект `729614da-885a-44ee-a83a-fe38af20b76f`; настройка не становится глобальным разрешением для остальных проектов. Новый проект требует собственной Sonar-привязки и runner.

API автоматически выбирает этот образ для снимка с `.csproj`, `.vbproj`, `.sln` или `.slnx`, если проектный build profile не переопределяет образ. Принимаются registry digest и полный локальный image ID; изменяемые теги не допускаются. Для рабочего окружения другого runner образ нужно заранее подготовить на нём либо опубликовать в разрешённом registry и закрепить registry digest.

При обновлении кода executor перезапустите только его локальный worker после завершения активных задач. Изменение JSON-конфига само по себе читается worker при следующем опросе.

## Исправления совместимости

Прежний amd64-образ под ARM-эмуляцией падал при сериализации Roslyn ruleset. Native ARM64-образ проходит этот этап. В пакете Scanner восстановлен executable bit вспомогательного CLI-скрипта.

После обновлений .NET каталог named mutex должен быть доступен текущему пользователю. Executor создаёт приватный `XDG_RUNTIME_DIR=/tmp/dotnet-runtime` с правами `0700`, сохраняя read-only корневую файловую систему и изоляцию контейнера. Причина изменения описана в [официальном issue dotnet/runtime](https://github.com/dotnet/runtime/issues/135726).

## Реальный GitLab CI: C# и обязательный gate

22 ноября 2026 выполнен `tests/e2e/sonar_dotnet_gitlab_ci.py` на локальном GitLab Self-Managed. Скрипт создаёт отдельную ветку `feature/sonar-dotnet-*` и MR, оставляя `main` без изменений, добавляет отдельный Sonar project/ref и запускает обязательную административную CI-конфигурацию. Credentials остаются в приватных локальных файлах.

```sh
.venv/bin/python tests/e2e/sonar_dotnet_gitlab_ci.py
# Продолжить наблюдение после перезапуска или retry GitLab job:
.venv/bin/python tests/e2e/sonar_dotnet_gitlab_ci.py --resume
```

Проверен MR !12, pipeline 72, job 79 и точный Git SHA `32e2d9e357fd001e0e949e0ca255d3107009198c`. Реальный SonarScanner.NET получил `profile=dotnet-build-v1`, передал отчёт в CE и вернул Quality Gate `OK`. CodeQL C#, Semgrep и Gitleaks завершились с полным покрытием. Скрипт скачал GitLab-артефакт `appsec-gate.json` и сверил SHA, pipeline/MR context и сохранённый gate. Доказательство: `.local/evidence/sonar-dotnet-gitlab-ci.json`.

Общий pipeline завершился отказом обязательного gate (`error`), а не PASS: минимальная C#-библиотека не содержит сторонних зависимостей, Syft классифицировал результат как `unsupported`, Grype/Trivy — `dependency_empty`; для этого коммита также отсутствует подтверждённое DAST-развёртывание. Причины gate: `incomplete_run`, `incomplete_scanner`, `ci_deployment_not_verified`. Это подтверждение полного маршрута GitLab → ASOC → Sonar.NET → gate artifact с сохранёнными ограничениями; оно не является доказательством успешного полного сканирования зависимостей или DAST.
