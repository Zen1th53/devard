# 0027 — Manual preliminary static analysis

Manual ZIP runs may select verified engines and apply at most twenty bounded relative Semgrep exclusion globs. Grype and Trivy automatically include Syft. An unavailable selected engine rejects the request before any run is created. Trivy remains restricted to explicitly enrolled projects; enabled full Trivy runs reject missing prerequisite profiles.

Any explicit selection or exclusion option captures `analysis_scope: preliminary` and `preliminary: true`, including a request selecting every engine. This is an investigative run: it cannot produce a promotion-authorizing security gate PASS. GitLab/CI snapshots reject these options. Legacy requests retain their exact idempotency hash and mandatory server profile.

The run records requested/effective engines and exclusions. Only Semgrep receives exclusions, as validated individual `--exclude=` argv entries. Source bytes, local rules, container isolation and other engines remain unchanged. Preliminary runs do not reconcile absence as a resolved finding.

The UI defaults to the mandatory profile. A separate preliminary checkbox enables the matrix and exclusion editor, with an explicit no-promotion explanation. This does not enable arbitrary commands, rules, remote configurations, SonarScanner or CodeQL.

Validation covers source restrictions, invalid and unknown options, missing profiles, prerequisite inclusion, legacy and option-sensitive idempotency, runtime argument boundaries, and fail-closed enabled Trivy prerequisites. Actual runtime evidence is recorded separately in `.local/evidence/preliminary.json` when available.

Для ручного ZIP-запуска с Semgrep можно передать `semgrep_rules` со списком ID из опубликованного профиля. API проверяет непустой список и уникальность ID, включает выбор в ключ повтора, профиль задания и входные данные Gate. Runner загружает полный закреплённый файл правил, проверяет его хеш и исключает каждое невыбранное правило отдельным аргументом. Приём отчёта проверяет принадлежность находок выбранным правилам. На локальном раннере один и тот же архив дал одну находку с исходным набором и ноль при выборе только `appsec.python.shell`. Оба запуска остались предварительными.
