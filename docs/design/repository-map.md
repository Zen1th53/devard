# Карта файлов проекта

Логическая структура; generated/cache/runtime каталоги показаны отдельно.
Пути относительны корня, дерево сокращено до основных зон ответственности.

```text
.
├── appsec_platform_spec_ru.txt       # исходное ТЗ, не менять
├── apps/
│   ├── api/
│   │   ├── manage.py
│   │   ├── config/                  # settings, routes, ASGI, body limits
│   │   └── core/
│   │       ├── models.py            # БД: domain entities, constraints
│   │       ├── services.py          # upload snapshot / create run
│   │       ├── execution.py         # lease / finalize / aggregation / cancel / retry
│   │       ├── gitlab_credentials.py # UI provisioning / org origin approval / private backing
│   │       ├── gitlab.py            # approved origin / secret refs / bounded API / ref resolve
│   │       ├── repositories.py      # connection / import / cancel API and permissions
│   │       ├── portfolio.py         # scoped portfolio / search / effective gate / pagination
│   │       ├── dashboard.py         # scoped Live Jobs / project pulse / capabilities / list metadata
│   │       ├── gates.py             # baseline policy / captured inputs / evaluator / history API
│   │       ├── triage.py            # ручной lifecycle / revision / decision history / audit
│   │       ├── project_services.py  # namespace и membership mutations
│   │       ├── authorization.py     # роли, inheritance, scope, permissions
│   │       ├── authentication.py    # session auth policy
│   │       ├── oidc.py              # OIDC login/callback/identity binding
│   │       ├── archive.py           # ZIP validation / manifest
│   │       ├── storage.py           # Local/S3 ports
│   │       ├── profile.py           # verified scanner profile
│   │       ├── views.py             # public HTTP API / read-side serializers
│   │       ├── project_views.py     # namespace/member API
│   │       ├── runner_views.py      # internal scoped runner API
│   │       ├── events.py            # SSE replay / access recheck
│   │       ├── health.py / uploads.py
│   │       ├── migrations/          # versioned DB schema
│   │       └── management/commands/ # demo seed
│   └── web/src/
│       ├── main.tsx                # session, routing, projects, direct finding page
│       ├── Projects.tsx            # построчный портфель / search / gate filters / paging
│       ├── Shell.tsx               # Header / Sidebar / project switcher / Live Jobs
│       ├── Workspace.tsx           # project routes and page data
│       ├── Overview.tsx            # gate/KPI/trend/categories/Pipeline
│       ├── GitLabConnectionForm.tsx # URL / numeric ID / write-only token / org approval
│       ├── GitLabSource.tsx        # connection / source import stages / expected SHA
│       ├── Scanning.tsx            # ZIP upload / immutable scanner capabilities
│       ├── Findings.tsx            # server filters / table / accessible drawer
│       ├── FindingContent.tsx      # shared evidence / triage / remediation
│       ├── Icons.tsx               # local SVG icons
│       ├── GatePanel.tsx           # ZIP gate / причины / срок / JSON решения
│       ├── TriagePanel.tsx         # решения, причины, история, конфликт версий
│       ├── SBOMPanel.tsx           # components/licenses/search/pagination
│       ├── DependencyEvidence.tsx  # reported advisories/fixes/CVSS
│       ├── RunPage.tsx             # run status / jobs / diagnostics / filtered findings
│       ├── GroupsPage.tsx          # отдельный раздел групп и namespace selection
│       ├── ProjectAdmin.tsx        # native project creation modal + project/group membership UI
│       ├── api.ts                  # HTTP/CSRF client
│       ├── useRunEvents.ts         # SSE + polling fallback
│       └── style.css
├── services/
│   ├── orchestrator/               # Temporal workflow, activities, outbox dispatcher
│   ├── fetcher/                    # durable source queue / credential-isolated Git blob export
│   └── runner/                     # trusted Linux executor / Podman runtime
├── scanners/adapters/semgrep/
│   ├── languages.py                # supported suffixes shared with snapshot reader
│   ├── descriptor.py               # scanner metadata
│   ├── rules.yaml                  # собственные Semgrep rules
│   └── parser.py                   # нормализация реального JSON report
├── scanners/adapters/gitleaks/       # pinned MIT config/license, redactor + parser
├── scanners/adapters/syft/           # catalog config + offline CycloneDX schemas/parser
├── scanners/adapters/grype/          # offline DB config + vulnerability normalization
├── packages/contracts/
│   ├── openapi.json                # HTTP API contract
│   ├── *.schema.json               # job/artifact/observation/finalize contracts
│   ├── states.json / entities.json
│   └── generate_client.py → client.ts # generated TypeScript types
├── infra/dev/                      # bootstrap, local services, Lima, verification
├── tests/
│   ├── unit/                       # ZIP/parser/runtime/storage/body limits
│   ├── integration/                # PostgreSQL API/authz/execution/OIDC/SSE
│   └── e2e/                        # browser scans, roles, SSE, restart/recovery
├── docs/
│   ├── design/                     # текущие карты, contracts, plan/status
│   ├── adr/                        # rationale принятых решений
│   └── runbooks/                   # реальные команды запуска/проверок
├── .github/workflows/              # CI
├── .marshal/                       # исторические design/plan inputs; не запускать
├── pyproject.toml / uv.lock         # Python dependencies
└── package.json / pnpm-lock.yaml   # frontend workspace/dependencies
```

## Локальные данные, не Git

```text
.local/
├── dev-env.json                  # приватная конфигурация, не печатать/не коммитить
├── gitlab.json                   # optional project-bound credential backing, 0600
├── scanner-profile.json          # runtime-verified local profile
├── postgres/ / pgdata/           # binaries / PostgreSQL data
├── identity/                    # Keycloak/JDK/config
├── objectstore/                 # SeaweedFS binaries/config/data
├── lima/ / vm-tools/ / vm-source/# Linux VM и readonly source export
├── evidence/                    # результаты реальных проверок и source snapshots
├── temporal/                    # CLI + persistent workflow history
├── browsers/                    # Playwright runtime
└── ...                          # локальные Node/Python/tools/process state
.venv/                           # Python environment
node_modules/                    # dependencies
apps/web/dist/                   # generated frontend build
```

`.gitignore` исключает runtime, credentials, caches и build outputs.
Git хранит исходники, contracts, migrations, lockfiles, тесты и документацию.
Новые архитектурные решения фиксируются ADR; небольшие законченные изменения —
отдельными коммитами с описанием поведения и проверок. Локальный commit не означает
push, deploy или независимое принятие MVP.

## CI identity slice

- `apps/api/core/ci.py`: CSRF/session token administration, dedicated bearer identity,
  verified pipeline checks/polling; no human API bearer impersonation.
- `apps/api/core/gitlab.py`: bounded GitLab pipeline and protected-branch verification.
- `services/fetcher/__main__.py`: CI pipeline SHA revalidation before snapshot/run.
- `apps/api/core/gates.py`: saved CI context and pinned policy evaluation.
- `apps/web/src/CISetup.tsx`: one-time token issue/expiry/revoke UX.
- `integrations/gitlab/`: stdlib Python client and protected-push YAML example.
- `tests/integration/test_ci.py`, `tests/unit/test_ci_client.py`: identity/context
  boundaries; protocol-fixture browser uses real fetch/scanners and the actual client.

`infra/dev/gitlab/`: Docker GitLab/Runner compose, verified host OCI loader, bootstrap
and loopback tunnel. `tests/e2e/gitlab_selfhosted_runtime.py`, `_boundaries.py`,
`_restart.py` and `gitlab-selfhosted.spec.ts`: opt-in real GitLab acceptance; separate
from the lightweight protocol fixture. All live secrets/state remain under .local.

## Trusted CI/OIDC/MR slice

- `apps/api/core/ci_oidc.py`: trusted settings, bounded JWKS/RS256, live job/pipeline
  verification, detached same-project MR binding and dedicated CI authentication.
- `integrations/gitlab/trusted_config.py`: self-contained pinned external job; embeds
  reviewed client, no checkout/project execution, Python isolated mode.
- `apps/web/src/CITrustSetup.tsx`, `GatePanel.tsx`: trust administration and captured
  pipeline/job/MR/config provenance.
- `tests/integration/test_ci_oidc.py`: signed identity, roles/CSRF, downgrade/replay
  and trust/claim boundaries. `gitlab_oidc_*.py` and `gitlab-oidc.spec.ts`: real GitLab
  push/MR/bypass/permissions/skip/final replay and UI acceptance.


## Merge admission / Security Hold — 2026-11-19

Live admission: apps/api/core/holds.py and merge_broker.py; models/migration 0017; integrations/gitlab/merge_hook.py; infra/dev/gitlab/install_merge_hook.py and merge_relay.py; apps/web/src/MergeControl.tsx and GatePanel.tsx. Tests: test_holds.py, test_merge_broker.py, test_merge_hook.py, gitlab_merge_runtime.py and merge-control.spec.ts. OpenAPI/DTOs include Hold, broker, decision, attempt, reconciliation and signed permit endpoints.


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
