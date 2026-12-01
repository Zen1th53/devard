# Contributing to Devard

For a bug report, include the version, user role, reproduction steps, expected behavior,
and sanitized diagnostic codes. Never publish secrets or private source code.

Development setup is described in docs/runbooks/local-development.md (historical Russian notes).
The principal checks are:

    uv sync --locked
    pnpm install --frozen-lockfile
    sh infra/dev/check.sh --offline
    pnpm build
    pnpm test:web

Integration tests require a separate test PostgreSQL database; see
infra/dev/check.sh --postgres. Do not run them against a production database.
Real scanner tests require a prepared integration host.

In a pull request, explain the problem, resulting behavior, and validation.
Preserve project isolation, DAST approvals, and exact-SHA binding.
Errors or incomplete coverage must never become a PASS. Update contracts when changing APIs.
Do not commit credentials, runtime state, databases, or generated release archives.

Terms for accepting external contributions are not established until a project license is selected.
