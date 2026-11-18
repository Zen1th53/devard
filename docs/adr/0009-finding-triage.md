# ADR 0009: Версионируемый ручной triage

Статус: реализовано, 2026-11-17. Scope: ручной workflow для ZIP-находок;
policy/gate, исключения и автоматическая корреляция веток остаются отдельно.

## Решение

Контракт определён в OpenAPI до API/UI. Finding хранит status
open/confirmed/in_progress/resolved/reopened, disposition active/false_positive
и triage_revision. Исторические находки мигрируют в open/active/revision 0.
TriageDecision хранит автора (User FK и actor_id в API), время, причину,
предыдущие/новые значения и последовательную revision. История пагинируется,
API не предоставляет её изменение/удаление.

POST /findings/{id}/triage требует finding:triage, непустую причину до 2000
символов и expected_revision. Это право принадлежит Security Analyst;
Owner/Maintainer/Security Approver не получают его автоматически. Чтение истории
следует существующему project scope. Source-sensitive evidence сохраняет свои
отдельные ограничения; причины нельзя использовать для публикации кода/секретов.

Транзакция блокирует Project, затем Finding, в том же порядке, что finalize.
Повторная проверка прав после блокировки учитывает отзыв membership. Конкурентная
запись со старой revision получает 409. Decision, обновление Finding и AuditEvent
коммитятся вместе; unique(finding, revision) защищает последовательность.

UI показывает текущие значения, доступные переходы, обязательную причину,
историю автора/времени и явное обновление при конфликте вкладок. Backend остаётся
источником проверки прав и переходов; скрытие формы не заменяет авторизацию.

## Границы

Scanner observations остаются неизменяемыми, повторный finalize для той же
finding identity не меняет ручное решение. У ZIP нет подтверждённой branch lineage:
отсутствие находки не доказывает исправление, повторное обнаружение автоматически
не открывает finding. Resolved — ручной workflow status, не доказательство
исправления на конкретном commit и не gate pass. False positive также не является
самостоятельным разрешением будущего gate. Accepted risk/waivers не входят в этот
API: им нужны отдельные scope, срок, approval и policy semantics.

Append-only история обеспечена API, а не криптографической защитой от DB admin.
Gate должен отдельно привязывать оценку к immutable source/run/policy, учитывать
полноту обязательных jobs и явно определять применимость решений к observations.

## Проверка

PostgreSQL tests покрывают переходы, reason/unknown fields, RBAC/superuser scope,
409, audit atomicity, повторное observation и две реальные конкурентные транзакции.
Browser scenario на сохранённой реальной Grype CVE проверяет все стадии, false
positive, историю, stale tab 409, мобильную ширину и Viewer POST=403.
