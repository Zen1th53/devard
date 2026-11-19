# Краткая модель угроз

Активы: исходники, memberships, immutable provenance, findings, runner identity.
Границы: browser/API; API/PostgreSQL и local artifacts; control plane/runner;
runner/недоверенный scanner; archive/report/parser. Local demo не публичный SaaS.

| Угроза | Мера | Проверка этапа 0 |
|---|---|---|
| IDOR и утечка кода Viewer | project scope, source:read на serializers/download | A/B и Viewer detail/report/ZIP/snippet denied |
| ZIP bomb/traversal/link | bounded streaming, нормализация имён, quarantine | hostile ZIP corpus до запуска |
| Report traversal/XSS | path containment, bounded schema parsing, text rendering | malformed report, host path, HTML |
| Подмена/повтор callback | authenticated runner, scoped capability, hash/size, fencing | wrong attempt/project, duplicate и late finalize |
| Зависший scanner после crash | runtime hard timeout, startup/periodic reaper | real kill/restart/reap |
| Выполнение кода и egress | rootless isolated Linux, resource limits, no network/build | runtime inspection и реальные ограничения |
| Потеря/дублирование данных | DB transaction, unique keys, outbox | restart, duplicate finalize, rollback |

Остаточные риски: kernel escape; компрометация host/admin; локальные demo credentials;
непроверенные runtime/версии. Продакшн и hostile multi-tenancy не поддержаны.


## Merge admission / Security Hold — 2026-11-19

Managed-target direct merge/push bypass is denied by a project server hook binding actual old/new ref, two parents, bot identity and one-attempt signed permit. HTTP/API or DB uncertainty cannot issue an automatic second merge. GitLab/host administrators and the merge-bot API credential remain trusted; removing the hook is outside the boundary, and a local hash alone does not attest installation. Admission serialization cannot undo a ref write already admitted before a new Hold. Detached-source checks do not prove safety of the synthetic merged tree. ADR 0018.
