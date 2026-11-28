# Devard: состояние подготовки к production — 26.11.2026

**Решение: production-допуск не выдан.** Подготовлена конфигурация и получены
локальные доказательства, но внешние условия допуска и опциональная приёмка ещё не закрыты.

## Реализовано в этом проходе

- Строгий `config.production`: HTTPS redirect, secure session/CSRF cookies через
  проверяемую конфигурацию, HSTS на текущий хост, запрет framing, PostgreSQL
  verify-full, запрет локальных HTTP/legacy bootstrap/JIT обходов.
- Production launcher с owner-only runtime JSON, deploy checks, loopback API и
  несколькими ASGI workers. Шаблон systemd; публичный ingress через Caddy.
- Preflight переносит OSV/Checkov scopes и CodeQL policy в runtime; существующие
  pinned profiles и права интеграций остаются обязательными.
- Заголовки CSP/nosniff/referrer/frame/HSTS в шаблоне Caddy.
- Шаблоны регулярного сбора метрик и alerts о зависимостях, зависшей очереди,
  отсутствии runners, устаревших метриках и неизвестном исходе merge.
- Обновлены Django REST Framework до 3.18.3 и Pillow до 13.0.0 после обнаружения
  известных уязвимостей в прежних зафиксированных версиях.
- Исправлены синтетический ZIP нагрузочного теста и выбор существующего проекта
  для реального многоязычного Semgrep fixture.
- Записан порядок выпуска, восстановления и возврата:
  [production-release.md](runbooks/production-release.md).

Эти изменения не означают, что systemd/Caddy/Prometheus уже установлены на боевом
сервере. Локальный API перезапущен с обновлёнными библиотеками, dev-конфигурация
не заменена production-настройками без реального домена и SSO.

## Проверенные результаты

| Проверка | Результат | Локальное доказательство |
|---|---|---|
| Все unit/integration после обновления библиотек | 688 passed, 1 skipped | `.local/production-python-tests-final.log` |
| Отдельные проверки доступа/контрактов/DAST boundaries | 31 passed, 362 неизменных исходных файла | `.local/evidence/independent-acceptance.json` |
| Фокусная браузерная приёмка после рестарта | 10 passed | `.local/production-browser-focused.log` |
| Полноэкранный finding с настоящим Semgrep source context | 1 passed | `.local/production-browser-source.log` |
| Полная сборка frontend | Успешно; предупреждение о большом chunk остаётся | `.local/production-web-build.log` |
| Аудит рабочих Python-зависимостей | Известных уязвимостей не найдено | `.local/evidence/production-dependencies-final.json` |
| Аудит рабочих frontend-зависимостей | 0 advisories | `.local/production-web-audit.json` |
| Изолированный backup/restore с карантином | 79 таблиц, 151 объект, 16 Gate replay | `.local/backups/production-readiness-20261126/restore-evidence.json` |
| Нагрузочный тест | Все заданные пороги выполнены | `.local/evidence/pilot-load.json` |
| Зависимости после рестарта | PostgreSQL/S3/Temporal TCP доступны, очередь пуста | `.local/production-metrics-final.json` |

Нагрузка: 50 проектов, 100 пользователей, 100 000 находок, 1 000 000 наблюдений,
10 одновременных HTTP клиентов. p95 портфеля 142.9 мс, списка находок 120.3 мс,
карточки 259.3 мс. Это loopback API/БД и синтетические callbacks; производительность
реальных сканеров и корпоративной сети не измерялась этим тестом.

Аудит зависимостей отражает известные advisories на момент проверки и не заменяет
security review. Название independent-acceptance относится к отдельному harness;
внешняя независимая проверка безопасности не проводилась.

## Браузерная приёмка: исправления

Оставшиеся 12 неуспешных сценариев закрыты повторным запуском. Вместе с ранее
восстановленным Semgrep-сценарием единый прогон дал **13 passed, 0 skipped**.
Общий браузерный прогон: **42 passed, 29 skipped, 0 failed**.
Подробности, реальное исправление OIDC и порядок воспроизведения:
[browser-acceptance-fixes-2026-11-26.md](browser-acceptance-fixes-2026-11-26.md).
Это закрывает перечисленные сбои, но не превращает пропуски других опциональных
сценариев и внешние условия production-допуска в успешные проверки.

## Внешние условия допуска

1. Адрес и характеристики production-сервера, DNS/HTTPS, corporate OIDC issuer и
   реальный GitLab; сейчас конфигурация с настоящими значениями не предоставлена.
2. Проверки merged-result pipelines и merge trains на поддерживающей редакции
   GitLab, реальное принуждение merge/release и отсутствие обхода вне ASOC.
3. Независимый security review и устранение блокирующих замечаний.
4. Encrypted off-host backups, matching secrets, восстановление Temporal,
   измеренные целевые RPO/RTO и подтверждённый cutover/rollback.
5. Установленный мониторинг, проверенная доставка alerts и назначенные ответственные.
6. Согласованные retention/ёмкость и нагрузочный прогон на целевой инфраструктуре.

До закрытия локальной приёмки и этих условий система остаётся прототипом/кандидатом
для контролируемого пилота, а не подтверждённым production-релизом.
