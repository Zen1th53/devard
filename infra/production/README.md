# Devard: пакет развёртывания · 30 ноября 2026

Пакет для выделенного Linux-сервера с Docker Engine и Docker Compose v2+.
Это single-host production candidate, не кластер высокой доступности и не
сертификат готовности к production. Состояние хранится отдельно от исходников.

Начните с [краткой инструкции](../../DEPLOYMENT.txt). После установки используйте
[руководство оператора](OPERATOR.md); проверки выпуска — [VERIFICATION.md](VERIFICATION.md).

## Первый запуск

Требуются Docker Engine, Compose, Buildx, Python 3.12+, OpenSSL, DNS-имя на этот сервер,
доступные 80/443. SSO необязателен; по умолчанию используется логин и пароль. Рекомендуемый старт: 4 CPU, 8–16 ГБ RAM,
SSD от 100 ГБ; фактическая ёмкость зависит от числа и размера исходников.
Scanner runners размещаются отдельно и в эту оценку не входят.

1. Проверьте SHA256 архива (`sha256sum -c ИМЯ.tar.gz.sha256`), распакуйте его
   и выполните `python3 -m infra.production.verify_release` внутри каталога выпуска.
   Checksum получите по доверенному каналу; пакет не имеет подписи издателя.
2. Скопируйте `infra/production/config.example.json` в `config.json`, задайте права
   `chmod 600 config.json`. Укажите домен и имя первого администратора.
   Режим по умолчанию — `auth_mode: local` (логин и пароль).
3. Пароль генерируется автоматически и сохраняется только на сервере в
   `/var/lib/devard/initial-access.txt` (0600, root). Можно заранее задать
   `admin_password` длиной 16–256 символов в закрытом config.json.
   В контейнер bootstrap передаётся хеш, а не открытый пароль.
4. Запустите развёртывание; затем войдите и измените пароль в «Мой профиль»:

```sh
sudo ./devard deploy
```

Если настроен SSO, проверяется HTTPS discovery OIDC и совпадение issuer.
Команда собирает версии из lock-файлов, запускает постоянные хранилища,
применяет Temporal/Django схемы, создаёт bucket и namespace, первого
администратора и запускает control plane. Только Caddy публикует 80/443.
Первый выпуск требует доступа к registry, Python/npm repositories и ACME.
Пакет содержит исходники и lock-файлы, а не offline-копии контейнерных образов.

## Дополнительный вход по SSO

Для новой установки можно дополнительно указать `oidc_issuer`, `oidc_client_id`,
`oidc_client_secret`. Сохраняйте `auth_mode: local`, чтобы логин и пароль оставались
доступны наряду с SSO. Callback: `https://ВАШ-ДОМЕН/api/v1/auth/oidc/callback`.
`admin_subject` необязателен в локальном режиме; при наличии связывает администратора
с точным OIDC subject. `auth_mode: oidc` — явный режим только SSO и требует subject.
SSO-провайдер и новый GitLab пакет не устанавливает. Существующий GitLab подключается
в интерфейсе. Перенос всей настройки SSO в UI ещё не реализован.

Повторный deploy не сбрасывает пароль администратора и не меняет способ входа
существующей установки. Не удаляйте runtime.json для смены auth-настроек: это
приведёт к попытке создания новых ключей. Для существующего runtime требуется
явное обновление конфигурации и подготовленная локальная учётная запись.

## Что развернётся

- Caddy + собранный frontend с HTTPS и security headers;
- Django ASGI API без Docker/Podman socket;
- отдельные orchestrator, source fetcher и сборщик метрик;
- PostgreSQL 16: отдельные роли/БД Devard и Temporal, проверяемый TLS;
- Temporal Server с постоянным SQL backend, отдельным schema job, без dev server;
- SeaweedFS S3 с credential и внутренним HTTPS proxy;
- постоянные volumes, healthchecks, limits и ограниченные Docker-логи.

Внутренний CA генерируется на сервере. Сертификаты PostgreSQL/S3 действуют год;
включите оповещение об истечении и плановое продление с сохранением CA. Публичный
сертификат Caddy продлевает автоматически при доступном ACME. Temporal изолирован
в private Docker network, его порт не опубликован; для multi-host нужен отдельный
проект защищённой сети/mTLS. Не публикуйте внутренние порты вручную.

## Сканеры и интеграции

Готовый control plane не означает наличие разрешения сканировать произвольную
сеть или подключение всех репозиториев. После входа администратор создаёт проекты,
настраивает GitLab/SSO назначения, закреплённые профили и регистрирует runners.
В чистой установке нет тестовых credential, шаблонов и проектов.

SAST/SCA/Secrets runner требует **rootless Podman, Linux cgroup v2 и seccomp**.
Его нельзя безопасно заменить контейнером с привилегированным Docker socket
на сервере API. Код всех адаптеров и CI/CD интеграций включён в архив. Порядок
установки исполнителей: [RUNNERS.md](RUNNERS.md).
CodeQL остаётся включён политикой `all-private`; CLI/toolchains и build profiles
нужно установить на его изолированном исполнителе. Sonar требует SonarQube и
проектных credentials. Новый GitLab и корпоративный SSO не устанавливаются автоматически
и не заменяются тестовыми сервисами. DAST требует согласованной области и
подготовленной сети; проверки доступа сохранены.

## Эксплуатация

```sh
sudo ./devard status
sudo ./devard logs
sudo ./devard check
sudo ./devard backup
sudo ./devard stop
```

`stop` не удаляет данные. Команды удаления volumes нет. Runtime и интеграционные
конфиги находятся в `/var/lib/devard`; их резервировать в защищённый secret store,
не вкладывать в обновляемый архив. JSON runtime содержит секреты; `docker compose
config` не следует публиковать вместе с отладочными материалами.

Backup сохраняет согласованный snapshot Devard БД и DB-referenced S3 objects.
Он **не заменяет** отдельный backup Temporal PostgreSQL, внутренних CA и секретов.
Скопируйте резервные копии за пределы сервера с шифрованием и проверьте восстановление.
Схема восстановления и карантин: `docs/runbooks/operations.md`.

Метрики записываются в private volume. Подключите защищённый Prometheus collector
и Alertmanager; правила в `infra/ops/monitoring/alerts.yml`. Получение уведомлений
внешним дежурным невозможно настроить без его адресов и monitoring stack.

## Обновление

Распаковать новый архив в новый каталог, сверить checksum и изменения миграций.
Сначала backup и staging-проверка. Использовать тот же `/var/lib/devard`; **не
запускать configure заново**. Затем из нового каталога `sudo ./devard deploy`.
Для возврата к старому коду нужна совместимость схемы; автоматического отката
деструктивных миграций нет. Для БД выполнять изолированный restore/quarantine.
Single-host не даёт zero-downtime/HA; согласуйте окно обслуживания.

Образы закреплены digest в `images.lock.json`; зависимости — lock-файлами и
requirements с hashes. Docker socket не смонтирован в сервисы. API работает
не root, read-only rootfs; writable только tmpfs и интеграционный каталог.
Хостовый root и владельцы Docker daemon имеют доступ ко всем контейнерам/томам:
ограничьте этот доступ и не размещайте здесь недоверенные workloads.

Документация, использованная при подготовке:
- https://docs.docker.com/compose/how-tos/production/
- https://docs.docker.com/compose/how-tos/use-secrets/
- https://docs.temporal.io/self-hosted-guide
