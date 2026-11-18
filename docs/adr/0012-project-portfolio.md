# ADR 0012: Построчный портфель проектов

Статус: реализовано, 2026-11-18. Scope: развитие workspace UI без mock проектов,
вымышленных веток/репозиториев и симуляции scanner progress.

## Контракт и метаданные

GET /projects/portfolio возвращает только accessible projects: project metadata,
organization/namespace, direct active Owners, gate последнего созданного run,
активные severity counts и последний активный либо последний созданный run с
завершёнными/всеми jobs. Filters q/gate применяются до 20-row pagination, next_page
и total описывают отфильтрованный scope. Поиск: name, UUID, объявленные stack/team,
organization и group. SQL subqueries выбирают последние run/evaluation; истечение
срока переводит статус в expired при чтении. Pass предыдущего run не переносится
на новый run без оценки. Проект без run/evaluation имеет not_evaluated.

Project получил optional technology_stack и team_name (migration 0012).
POST /projects сохраняет их вместе с обычной namespace authorization и созданием
Owner membership. Длина каждого поля ограничена 200 символами. Это объявленные
пользователем метаданные; team_name не выдаёт RBAC, не создаёт группу и не меняет
Owner. Existing projects получают пустые строки, не выдуманный стек или команду.
API project detail/list также возвращают поля; обновление существующих метаданных
и отдельная team entity пока не входят в этот UI-блок.

Portfolio не читает source code и не выдаёт raw reports/snapshot keys. В текущем
ZIP-only режиме ветка и Git repository не существуют: UI показывает это явно.
Данные scanner_profile.languages не выдаются за фактически обнаруженный стек.
Counts исключают resolved/false_positive, а gate сохраняет отдельную консервативную
семантику. Нормализованная severity observations привязана к конкретному run.

## UI

Projects.tsx заменяет старые плитки насыщенными строками. Вся строка — semantic
Link: mouse/keyboard/new tab доступны без отдельного обработчика div. ID, stack,
team/namespace, direct Owners, gate и scanner status видны до перехода в Home.
Поиск/filters/page сохраняются в URL; после возврата через header query и input
согласуются. Refresh каждые 5 секунд отражает настоящие job states. Progress —
terminal jobs / total, не оценка времени scanner и не random percentage.

ProjectCreator использует native modal dialog с accessible label, фокусом,
Escape и кнопкой закрытия. Сохраняются выбор organization/group, создание группы
и existing membership administration — namespace authority не заменена произвольной
строкой team. Ошибки не создают локальные fake projects. После успешного POST modal
закрывается, списки инвалидируются, появляется ссылка на созданный проект.

Shell позволяет вернуться к портфелю через «Все проекты». Текущий проект добавляется
в select даже вне первых 100 старого dropdown API; портфель сам пагинирует весь
разрешённый scope. При смене проекта сохраняется выбранный раздел workspace.
Home дополнен объявленными stack/team. Existing Home/Scanning/Findings/Drawer
сохранены; Git/custom profile selection/DAST остаются явно недоступными.

## Что не переносится из прототипа

- Не присваивать PASSED новому проекту только из-за нулевых findings.
- Не показывать scans другого проекта, если выбранный ещё не имеет запусков.
- Не генерировать Git URL, branch, CVSS, team/technology или findings из примеров.
- Не считать run counts дельтой сопоставимых Git revisions; ZIP lineage отсутствует.
- Не собирать неиспользуемые DAST tokens и не показывать fake HTTP 200/ping.

## Проверка

PostgreSQL: scope/revocation/superuser default deny, реальный pagination boundary,
search/gate до pagination, expiry, latest run invalidation, метаданные creation и
отсутствие роли из team label. Browser: portfolio filters, modal + persistence,
row→Home→dropdown→portfolio, desktop/mobile, а также существующие OIDC, membership,
gate, SBOM, source restrictions и drawer. Скриншоты в .local/evidence/portfolio-*.png.
