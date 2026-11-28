# Состояние запрошенного расширения

Обновлено 22 ноября 2026. Наличие реализации и успешная реальная приёмка указаны отдельно; таблица не объявляет весь первоначальный ТЗ закрытым.

Пункт 6 — автоматические патчи и создание MR — исключён пользователем. Ссылки на уже существующие MR сохраняются.

| Пункт | Реализовано и проверено | Ещё требуется |
|---|---|---|
| 1. Активный и сценарный DAST | ZAP crawl + active, максимальная сила правил, общие TLS/auth/RPS/исключения; OpenAPI параметры/тела; упорядоченные GET/POST/PUT/PATCH/DELETE; редактор сценариев, JSON/header → переменные → следующие запросы, assertions, cleanup, ревизии и повторное утверждение; Postman raw/form/query/header inputs; ограничение времени с partial; CI-конфигурация active с проверкой deployed SHA | Multipart/binary и синхронные JavaScript hooks реализованы и прошли реальную ASOC/worker-приёмку. Не реализованы async hooks, pm.sendRequest, полный Postman/Chai API; расширенные сценарии требуют отдельной проверки |
| 2. Nikto и Nuclei | Реальные движки; 7 240 записей Nikto; 11 968 HTTP-шаблонов Nuclei в pinned inventory; выбор групп; API → зарегистрированный worker → Findings проверен | Длительная приёмка полного набора на репрезентативных приложениях; число настроенных правил не означает, что каждое правило применимо или завершено |
| 3. Дополнительные сборочные анализаторы | CodeQL Rust/Cargo, pinned SDK, 31 security-and-quality запрос; реальные Docker extraction и SARIF; общее определение языков/CI | Kotlin также прошёл реальный extraction/SARIF (`codeql-kotlin-runtime.json`). Версионные сборочные профили и SonarScanner.NET реализованы. Нативный ARM64 executor SonarScanner.NET прошёл реальную C# сборку, upload и CE SUCCESS: 4 issue, включая 1 vulnerability и 1 bug (`sonar-dotnet-runtime.json`). Выбор этого профиля через UI/CI проверен API-тестами; отдельный полный GitLab pipeline с этим C# fixture не выполнялся. Swift runner реализован, но текущий macOS 27 не поддерживается CodeQL: нужен совместимый macOS 15/26 и Xcode ниже 27 |
| 4. Цепочки зависимостей | npm/CycloneDX, Cargo, uv/Poetry, Composer, NuGet resolved assets; неоднозначные связи не угадываются | Maven/Go resolver и привязанный к CI run импорт resolved graphs реализованы. Остаётся проверка на репрезентативных Maven monorepo; Go-тест трёх модулей в Docker без сети прошёл; без resolved edges связи не угадываются |
| 5. История внесения дефекта | GitLab blame точного SHA с проверкой совпадения строки снимка; кнопка в source viewer; реальные API/UI-проверки | Импорт candidate и всех прямых родителей, сравнение завершённых сканов с одинаковым профилем реализованы. Для подтверждения конкретной находки нужны эти реальные сканы; blame сам по себе остаётся атрибуцией строки |
| 6. Автоматические исправления/MR | Исключено по указанию пользователя | Не входит в текущий объём |
| 7. SLA и эскалации | Версионные политики организации/проекта, приоритеты, предлагаемые сроки, явные сохранённые deadlines, durable in-app уведомления, этапы эскалации, история, права и optimistic concurrency | Внешние каналы уведомлений и корпоративная приёмка, если они нужны; автоматическое назначение сохранённого deadline из предложения не выполняется |
| 8. Внешние входы | Импорт внешнего SBOM и registry image inputs подключены к общему pipeline; API/UI и интеграционные тесты, локальная registry-приёмка (`registry-input.json`) | Приёмка корпоративных registry и их credential-профилей |
| 9. Окружения проекта | Мастер local Docker / existing endpoint, immutable templates, выбранный runner, шесть проверок, утверждение, API-сценарий входа, OIDC-вход из UI, переход в Scanning по одному ID; реальная проверка local/HTTP/HTTPS и отказа недоверенному TLS | Source snapshot → offline build → окружение и внешний HTTPS deployment proof реализованы; оба пути прошли ASOC/worker/ZAP-приёмку. Администратор готовит pinned base images/build profiles и credential-профили; универсальная сборка любого стека без настройки не гарантируется |

Отдельная корпоративная приёмка GitLab Premium/Ultimate, OIDC, Jira, SonarQube и внешних worker hosts требует действительных подключений/прав. Локальные тесты не заменяют эти проверки. Многохостовая эксплуатация, внешняя репликация backups и восстановление на отдельном хосте ещё не закрыты.

Описание текущих контрактов и локальной проверки: [ADR 0033](adr/0033-active-dast-and-triage-policies.md).

Stateful API-сценарии: [формат, редактор и проверка](dast-api-workflows.md).

Мастер окружений и точные границы: [Окружения проекта](project-environments.md). Полный прогон активных правил всех движков на всех стеках не заявляется: ограниченная по времени локальная приёмка сохраняет честное `partial`, которое не проходит обязательный gate.

## Проверки последнего изменения

- Общая unit/integration регрессия: **602 passed, 1 skipped** (изолированные настройки; только PostgreSQL-параметры локального стенда).
- Дополнительная регрессия отмены: отдельный двухсоединительный тест гонки callback/cancel прошёл.
- Проверки схем OpenAPI/JSON, сгенерированных DTO, Django system check и отсутствия пропущенных миграций прошли.
- Browser acceptance: мастер окружений, административные шаблоны, мобильная ширина, точный выбор DAST-цели, API-вход/бизнес-сценарий и реальный OIDC-вход через Keycloak.
- Runtime acceptance: реальный ZAP на локальном Docker-окружении, существующем HTTP и HTTPS; недоверенная CA отклоняется. OIDC access token подтверждён настоящим userinfo endpoint.

Пропущенный в общем прогоне CodeQL Docker integration затем выполнен отдельно с локальным bundle: **1 passed**. После изменения Sonar.NET отдельно прошли **8 API-тестов**. Нативный образ Sonar.NET закрепляется в операторском binding конкретного проекта; это не глобальная настройка всех будущих подключений.

Последующее расширение: `.local/evidence/project-environment-source.json`, `project-environment-attestation.json`, `project-postman-runtime.json`, `go-monorepo-resolution.json`; полный C# CI proof и причины непрохождения общего gate — в [Sonar.NET](sonar-dotnet-runtime.md).

## Итог расширения 22 ноября

Общая unit/integration регрессия после source build, внешнего deployment proof и Postman runtime: **637 passed, 1 skipped**. После этого отдельно прошли 20 целевых тестов Postman/upload/Syft для последних поправок (динамические начальные переменные и объяснение отсутствующих .NET inventory inputs). UI build, OpenAPI/JSON contracts, generated client, Ruff затронутых файлов и diff whitespace checks прошли. Шесть browser проверок мастера/редактора прошли. Условный CodeQL Docker test требует APPSEC_CODEQL_TEST_BUNDLE; ранее он выполнен отдельно, а текущий C# GitLab pipeline дополнительно подтвердил реальный CodeQL.

Реальные ASOC API → выбранный worker → приложение → ZAP проверки: source-build, внешнее attestation и Postman JS+binary upload завершены. Swift на текущем macOS остаётся внешним блокером. Корпоративные подключения и полная совместимость со всеми API Postman не заявляются проверенными.
