# Scanner port

descriptor() → scanner ID/category/version/image digest/architecture,
capabilities/config schema/outputs/license requirements. validate(profile,input)
→ explicit errors/warnings/unsupported. plan(context) → job.schema.json.
collect(attempt) → artifact manifest, exit status, bounded structured diagnostics,
coverage. parse(artifacts) → observation.schema.json[] с evidence references.
Не принимать argv/image/mounts от пользователя; JobSpec генерирует trusted adapter,
runner дополнительно сверяет allowlist. Schema не заменяет runtime policy.

Первый adapter: Semgrep CE, Python, собственный local rules pack. Rule metadata
доверенная/закреплённая; report недоверенный. Mapping ERROR→high, WARNING→medium,
INFO→info; сохранять original. Неизвестная severity/version → parse error.
Clean/findings определяются после валидного report и coverage, exit status отдельно.
Лимит report 20 MiB; paths должны находиться в manifest snapshot; end>=start.
Не выдумывать CVE, trace, git SHA. Лицензия/версия engine пока не проверены.
