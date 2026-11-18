# ADR 0010: Сохранённый security gate для ZIP

Статус: реализовано, 2026-11-18. Это baseline evaluator и UI для ZIP;
GitLab exact-SHA/CI enforcement, редактирование/наследование политик и исключения
не объявляются завершёнными.

## Контракт и политика

POST /gates/evaluate принимает только run_id, требует gate:evaluate (Developer
и включающие его роли). Viewer читает GET /scan-runs/{id}/gate и GET /gates/{id}
по gate:read. Session/CSRF и project scope действуют как в остальных API;
superuser не обходит scope. Клиент не выбирает ослабленную policy и не передаёт
свой verdict/набор findings.

Встроенная immutable policy static-zip-v1 сохраняется как PolicyVersion с JSON
и SHA256. Обязательны Semgrep/Gitleaks/Syft/Grype независимо от job.required.
Scope — все observations данного run; High/Critical и каждый Gitleaks secret
блокируют. Аналитическая подтверждённость не требуется: ожидание ручного review
не должно автоматически пропускать scanner findings. Unknown severity даёт error.
Нет exemption по resolved/false_positive; accepted risk/waivers, manual holds,
new-only baseline, confidence/KEV/EPSS policies и организационное наследование —
последующие блоки. Нет API изменения политики даже для Owner.

Исходное ТЗ допускает настраиваемые policy; этот блок реализует одну консервативную
baseline. Для новой семантики нужна новая version и отдельная работа по authority,
mandatory inheritance, pinning к новым runs и применимости решений. Текущий run
оценивается явно выбранной сервером static-zip-v1 при запросе, исторические runs
не выдаются за выполненные с ранее закреплённой policy.

## Оценка и воспроизводимость

GateEvaluation сохраняет actor/time, run/snapshot/archive SHA256, policy FK,
JSON inputs + SHA256, status, причины по observation/finding и expires_at.
Inputs содержат состояния jobs, hashes frozen profiles/provenance/reports,
references artifacts и observations, нормализованную severity, triage revision
и значения (без причины/исходников). API JSON позволяет повторить функцию
core/gates.py:verdict с захваченным policy document и временем оценки.
JSON metadata доступно по project permissions, без ZIP/snippets/storage keys.
API не редактирует/удаляет policy/evaluation history. Это не защита от DB admin.

Блокировки run → project совпадают с finalize; project блокировка сериализует
triage/membership changes. После блокировок права проверяются повторно. Сохранение
GateEvaluation и AuditEvent атомарно. Разные запросы создают разные evaluations;
исторические результаты сохраняются, GET run gate возвращает последний.

При незавершённом run возвращается pending. Terminal run с отсутствующим,
ошибочным/partial/unsupported scanner либо неполным aggregate coverage даёт error;
известные блокирующие находки остаются в причинах. При полном покрытии: fail при
нарушениях, иначе pass. Cancel никогда не даёт pass. Это решение не выводится
из одного completed и не зависит от фильтров UI.

TTL — 24 часа от finished_at, не от нажатия кнопки. Для Grype действует также
предел built_at + 72 часа. Истечение более раннего срока даёт expired, в том числе
при чтении ранее сохранённого pass/fail/error; evaluated_status сохраняет исходный
вердикт. Повторная оценка не освежает старый scan. Pending никогда не является pass;
для получения результата после завершения надо вычислить новую evaluation.

## Observation severity и старые данные

Migration 0011 добавляет immutable Observation.severity; finalize сохраняет её
из parser normalization. Gate не берёт severity общей Finding, которая может
измениться после другого run. Исторические observations получают unknown:
мы не восстанавливаем якобы исходную severity из текущей Finding. Для них нужен
новый анализ; пустые reports не требуют backfill. Исторические source/observations
и предыдущие решения triage не переписываются.

## UI и границы

GatePanel в RunPage показывает решение, policy, ZIP hash, срок и причины со
ссылками на findings; JSON включает полный список и inputs. UI показывает первые
50 причин, не отбрасывая остальные из оценки. Viewer не видит кнопку вычисления.
ZIP hash не превращается в Git SHA; решение одного run не используется для другого.
До GitLab binding/enforcement результат не разрешает CI/merge/deployment.

## Проверки

PostgreSQL API tests проверяют scope/CSRF permissions, unknown fields, атомарный
аудит, missing/partial/failed/skipped job, unknown severity, TTL без продления,
неизменность сохранённых inputs, независимость от Finding severity/triage и replay.
Два реальных four-scanner ZIP runs проверяют vulnerable→fail и clean→pass;
browser проверяет UI/JSON/mobile/Viewer denial. Evidence: .local/evidence/gate.json.
