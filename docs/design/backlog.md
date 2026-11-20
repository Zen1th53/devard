# Backlog и критерии

Ниже сохранена исходная этапная разбивка; актуальное выполненное покрытие — в конце файла и delivery-2026-11-20.md. Матрица разделов ТЗ: traceability.json; этап обозначает первое
частичное покрытие раздела, не выполнение всего раздела.

0. Contracts → slice → delivery. ZIP → real Semgrep → durable finding → UI;
negative ZIP/auth/parser/fencing tests; H1 restart E2E и M2 crash/reaper на Linux.
AC01/03/06/09/10/17/19 применяются к ограниченному контуру Semgrep/ZIP.
1. OIDC, hierarchy/RBAC, S3, Temporal, SSE, GitLab exact SHA; AC01/02/08/09/17.
2. Gitleaks/Syft/Grype, baseline lifecycle/SBOM, exact-SHA gate; AC05/07/10/15/16/18.
3. Trivy/OSV/Checkov/CodeQL при лицензии, enrichment, triage, CI imports/reports;
AC04 всех static adapters, AC05 cross-tool, AC17 import idempotency.
4. ZAP/Nuclei scope/auth/API; AC11/12/13 и real runs каждого DAST adapter AC04.
5. Guided DAST, restore/load/hardening, optional DefectDojo; AC14/19/20.

Открыто перед slice delivery: выбранные версии и lockfiles, лицензии/digests,
Linux runtime, независимая current-source проверка H1. Не требуется до contracts.
GitLab version/tier и enforcement проверяются перед этапом 1/2, CodeQL license —
перед активацией, production DAST сети/окна — перед этапом 4.


## Merge admission / Security Hold — 2026-11-19

Closed in the managed local same-project detached-MR slice: delayed merge freshness and basic expiring reasoned Security Hold, with separate merge bot, server hook, current-policy gate replay and outcome reconciliation (ADR 0018). Remaining: production hook/DNS/TLS/secret-store rollout, ASOC runner identities and revoke/rotation, merged-result/fork/train/release semantics, waiver/approval, independent integrated acceptance; then DAST and additional engines/ticket integrations.


## Интеграционный проход 2026-11-20 — актуальный срез

Реализованы project-scoped runner credentials/revoke, независимые risk waivers,
контекстный lifecycle/корреляция Findings, GitLab issues, protected-tag и target-SHA
CI, локальный approved Nuclei/ZAP DAST с отдельным gate, scoped offline Trivy как
пятый required scanner, preliminary выбор сканеров/исключения без promotion PASS,
backup/isolated restore/quarantine, deployment preflight и operational metrics.
Проверены реальные пятисканерные MR/tag PASS и уязвимый FAIL, настоящие DAST,
source lifecycle, waiver/revoke и восстановление без подмены live DB.

Подробные результаты, evidence и оставшиеся границы:
[delivery-2026-11-20.md](delivery-2026-11-20.md). Полное исходное ТЗ и production
cutover не объявляются завершёнными. Следующие блоки: корпоративное развёртывание,
расширенные GitLab/MR/release semantics, HTTPS/active/guided DAST, лицензируемые
сканеры/Jira/произвольные rulesets и независимая полная эксплуатационная приёмка.
