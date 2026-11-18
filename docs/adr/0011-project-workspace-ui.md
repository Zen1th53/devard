# ADR 0011: Рабочее пространство Home / Scanning / Findings

Статус: реализовано, 2026-11-18. Основание — согласованное владельцем направление
UI с Header/Sidebar, project switcher, Home pulse, оркестрацией и triage drawer.
Примерный React-код использован как визуальный ориентир; mock projects/findings,
симуляция progress, fake ping и локальные изменения статусов в приложение не перенесены.

## API сначала

OpenAPI/generated DTO расширены для GET /activity, /projects/{id}/overview и
/projects/{id}/scan-capabilities. Query filters FindingList применяются **до**
100-row pagination: q, severity, status, disposition, source, scanner, active_only.
Фильтрация по q охватывает title/rule/path и сохранённые CWEs. Finding metadata
дополнены project_id, created_at, scanners, cwes и последней сохранённой start_line.
Сниппеты/raw reports не включаются. Semgrep CWE сохраняется из parser normalization
в location при новых finalize; старым observations CWE не приписывается задним числом.

Activity считает running/starting/collecting jobs всех accessible projects,
отдельно queued/blocked. Terminal runs исключены. Это число scanners, не runs и
не claims о CPU utilization. Header опрашивает endpoint каждые 3 секунды независимо
от вкладки; при ошибке показывает отсутствие данных вместо ложного нуля.

Overview агрегирует весь проект, не первую страницу findings. Активными считаются
не resolved и не false_positive. KPI учитывают текущую Finding.severity; gate
по-прежнему использует immutable Observation.severity своего run. Trend — 30 UTC
calendar days: Finding.created_at и переход TriageDecision в resolved (distinct
finding за день). Weekly — сумма последних семи дней, повторные закрытия в разные
дни остаются отдельными ручными действиями. Это не автоматическая верификация
исправлений и не net difference в сравнении Git baseline.

Категории — фактические SAST / Secrets / Vulnerable dependencies по scanner sources.
OWASP Top 10 mapping, ASOC score, SLA/EPSS, недоказанная exploitability и fake CVSS
не добавляются. Источники не интерпретируются как подтверждение двумя независимыми
сканерами. Badge нескольких scanners означает несколько источников и только это.

Сводка содержит последние 10 runs, terminal jobs / total и реальные severity counts
observations выбранного run. Прогресс означает долю завершённых jobs, включая
failed/skipped; это не процент времени выполнения scanner. Counts не помечаются
как «+новые», поскольку ZIP branch/baseline lineage отсутствует.

Home gate относится исключительно к **последнему созданному run**. Если его gate
ещё не вычислен, показывается NOT EVALUATED; старый pass не переносится. Expired
учитывается через существующий gate metadata. Home не выводит pass/fail из KPI.

## Frontend и маршруты

- Shell.tsx: Header, проектный select, Live Jobs, sidebar, logout. Direct run/finding
  pages определяют project из backend metadata. Desktop sidebar превращается в
  mobile navigation; ссылка пропуска к основному содержимому доступна с клавиатуры.
- /projects/:id — Home, Overview.tsx: gate banner, KPI, SVG trend + доступная
  таблица данных, donut/legend, Pipeline. Administration UI сохранён ниже overview.
- /projects/:id/scanning — Scanning.tsx: ZIP upload/start, проверяемые capabilities,
  фактические версии/rule counts, фиксированный профиль и policy. POST выполняет
  старый snapshot/run контракт с CSRF/idempotency; изменения профиля не имитируются.
- /projects/:id/findings — Findings.tsx: URL query filters, pagination, scanner/CWE
  metadata и native dialog drawer. Dialog удерживает фокус, закрывается Escape,
  возвращает фокус, имеет доступное название; direct link на finding сохранён.
- FindingContent.tsx используется drawer и /findings/:id. Evidence/source/raw
  visibility остаётся server-controlled; TriagePanel использует прежний revisioned
  API и причины. Быстрые кнопки только выбирают значения, не обходят reason/submit.
- RunPage/SBOM/Gate/Groups/ProjectAdmin сохраняют существующие endpoints и flows.

Общие Dark UI styles — style.css, иконки — локальные SVG в Icons.tsx. Новые UI
библиотеки/сетевые fonts/CDN не добавлены. SSE для активных project runs сохраняется,
обновляет overview/activity/findings; REST polling остаётся fallback.

## Границы доступности

Работают ZIP + утверждённые Semgrep/Gitleaks/Syft/Grype. Выбор ветки/SHA/PR,
пользовательские rulesets, исключения директорий, глубина анализа, SonarScanner,
Trivy, DAST ZAP/Nuclei/Nikto, auth/RPS/OpenAPI и Jira/GitLab tickets пока не подключены.
UI явно показывает planned/readonly; не собирает неиспользуемые bearer tokens и
не обещает HTTP healthcheck. User-selectable profiles требуют отдельного backend
контракта/authority и не должны ослаблять mandatory gate.

## Проверки

PostgreSQL checks покрывают accessible-project activity с отзывом membership,
overview counts/trend/triage/latest gate, server filters/CWE, unknown input и
фильтрацию за пределами первой страницы. Browser — реальные fixtures/evidence,
все три вкладки, drawer/keyboard/Escape, фильтры, project switching, Viewer,
мобильная ширина, прежние ZIP/scanner/gate/membership workflows. Скриншоты:
.local/evidence/workspace-{home,scanning,drawer}-desktop.png и home-mobile.png.
Это не приёмка GitLab/DAST или production accessibility audit.
