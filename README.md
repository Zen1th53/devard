<p align="center"><img src="apps/web/public/brand/devard-logo.svg" width="120" alt="Devard"></p>
<h1 align="center">Devard</h1>
<p align="center"><strong>Безопасность приложений в одном рабочем пространстве</strong></p>
<p align="center">Application Security Orchestration & Correlation · Release Candidate</p>
<p align="center"><a href="DEPLOYMENT.txt">Установка</a> · <a href="infra/production/OPERATOR.md">Руководство пользователя</a> · <a href="https://github.com/devard-asoc/devard/releases">Скачать выпуск</a></p>

Devard объединяет анализ исходников, зависимостей, секретов и работающих приложений.
Команда подключает проект, запускает проверки, разбирает находки и оценивает
Security Gate для поставки кода.

## Возможности

| Область | Возможности |
|---|---|
| Проекты и доступ | Организации, группы, проектные роли, системное администрирование и аудит |
| SAST | Semgrep, CodeQL, SonarScanner |
| SCA / Secrets / IaC | Syft, Grype, Trivy, OSV-Scanner, Gitleaks, Checkov |
| DAST | OWASP ZAP, Nuclei, Nikto; согласованные цели, сетевые границы, лимиты нагрузки |
| Авторизация приложения | Bearer, Cookie, формы, OIDC и API-сценарии |
| Findings | Единый реестр, контекст кода, доказательства, триаж и история |
| GitLab / CI/CD | Импорт точного SHA, проверки pipeline, Gate, интеграции merge и release |
| Runners | Регистрация проектных исполнителей, допуск, очередь и диагностика |

Доступность сканера зависит от установленного runtime, профиля и поддерживаемого
языка/сборки. SonarScanner требует SonarQube. Функции GitLab зависят от редакции
и настроек сервера.

## Как работает Devard

**Проект → исходники или согласованная цель → runners → сканеры → Findings → Security Gate**

1. Администратор создаёт пространство, пользователей и роли.
2. Команда подключает GitLab и проектных исполнителей.
3. Разработчик запускает статический анализ и изучает Findings.
4. Для DAST инициатор описывает цель, авторизацию, сканеры и API-сценарий.
5. Security Approver согласует сетевые и API-границы. Runner проверяет подключение.
6. Команда выполняет проверки, разбирает риски и оценивает Gate.

Подключение GitLab само по себе не запрещает прямой merge или релиз:
механизм принудительного контроля на стороне GitLab настраивается отдельно.

## Быстрый старт

Нужны Linux, Docker Engine, Compose v2, Buildx, Python 3.12+, OpenSSL,
домен и порты 80/443. Для сборки требуется доступ к реестрам и зависимостям.

Скачайте архив и SHA256 из [Releases](https://github.com/devard-asoc/devard/releases).
Подставьте имя выбранного выпуска:

    sha256sum -c devard-ДАТА-ИДЕНТИФИКАТОР.tar.gz.sha256
    tar -xzf devard-ДАТА-ИДЕНТИФИКАТОР.tar.gz
    cd devard-ДАТА-ИДЕНТИФИКАТОР
    python3 -m infra.production.verify_release
    cp infra/production/config.example.json config.json
    chmod 600 config.json

В config.json задайте свой домен и имя первого администратора. Затем:

    sudo ./devard deploy

Начальные credentials доступны только на сервере:

    sudo cat /var/lib/devard/initial-access.txt

Вход по логину и паролю включён по умолчанию; SSO опционален.
GitLab не устанавливается. Команда поднимает основные сервисы Devard;
[исполнители сканеров](infra/production/RUNNERS.md) готовятся отдельно.

Полная инструкция: [DEPLOYMENT.txt](DEPLOYMENT.txt).

## Документация

- [Установка и обновление](infra/production/README.md)
- [Руководство пользователя и администратора](infra/production/OPERATOR.md)
- [Подготовка runners](infra/production/RUNNERS.md)
- [API-сценарии и передача значений между шагами](docs/dast-api-workflows.md)
- [Окружения и согласование](docs/project-environments.md)
- [Резервное копирование и восстановление](docs/runbooks/operations.md)
- [Пошаговый пользовательский прогон](docs/user-walk-2026-11-29.txt)
- [Архитектура и роли](docs/user-architecture.md) — исторический срез; актуальные роли см. в руководстве оператора.
- [Участие в разработке](CONTRIBUTING.md) · [Безопасность](SECURITY.md)

## Статус

**Release Candidate. Полная production-готовность не подтверждена.**

Проверены реальные статические сканеры, GitLab CI, Sonar, SSO Devard,
DAST и HTTPS-вход Form/Bearer/Cookie на отдельной установке из архива.
[Отчёт](docs/archive-integrations-verification-2026-11-30.txt) содержит результаты
и ограничения, включая частичное покрытие Nuclei/Nikto.

Ещё нужны проверки DAST OIDC в целевое приложение, принудительного контроля
публикации релизов, отказоустойчивости и длительной нагрузки.
Наличие реализации или теста не означает приёмку каждой интеграции и всех языков.

## Лицензирование

Открытая лицензия на собственный код Devard пока не выбрана.
Публичность репозитория сама по себе не предоставляет разрешительную лицензию.
Сторонние компоненты сохраняют свои условия: [THIRD_PARTY.md](THIRD_PARTY.md).
