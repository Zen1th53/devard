# Scanner port

descriptor() → scanner ID/category/version/image digest/architecture,
capabilities/config schema/outputs/license requirements. validate(profile,input)
→ explicit errors/warnings/unsupported. plan(context) → job.schema.json.
collect(attempt) → artifact manifest, exit status, bounded structured diagnostics,
coverage. parse(artifacts) → observation.schema.json[] с evidence references.
Не принимать argv/image/mounts от пользователя; JobSpec генерирует trusted adapter,
runner дополнительно сверяет allowlist. Schema не заменяет runtime policy.

Текущий adapter: pinned Semgrep OSS 1.145.0, Python/JavaScript/TypeScript,
собственный local MIT pack (4 правила), parser v2. Rule metadata
доверенная/закреплённая; report недоверенный. Mapping ERROR→high, WARNING→medium,
INFO→info; сохранять original. Неизвестная severity/version → parse error.
Clean/findings определяются после валидного report и coverage, exit status отдельно.
Лимит report 20 MiB; paths должны находиться в manifest snapshot; end>=start.
Не выдумывать CVE, trace, git SHA. Версия проверена в Linux; license_reviewed закреплён в operator profile.
Правила/покрытие и real Juice Shop ограничения: [ADR 0005](../adr/0005-semgrep-js-ts.md).
