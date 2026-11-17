# ADR 0005: Python + JavaScript/TypeScript Semgrep profile

The verified pinned Semgrep OSS image is unchanged (1.145.0); local MIT rules
now contain four checks: Python eval/shell=True, JS/TS eval (review-level warning),
and request body/query/params taint into raw Sequelize SQL. These are narrow checks,
not an OWASP Top Ten completeness claim. SQL fixtures include safe parameterized
queries as negatives. No application code, build or dependency installation runs.

Shared suffix/language support lives in scanners/adapters/semgrep/languages.py.
Snapshot reader and parser use the same supported set. Parser v2 requires the
expected supported files to be scanned; errors/skips yield partial, no supported
sources yields unsupported. This is execution coverage of configured checks, not
coverage of every language or vulnerability. Engine/report paths remain untrusted;
evidence is derived from hash-verified snapshot content. Rules changes require
operator profile hash verification and runner profile rollout. No registry rules,
user-provided argv or build hooks are enabled.

Profile id python-js-ts-semgrep-local-v2 is frozen into each new run with languages,
rule_count, version and rules SHA256. Public run metadata exposes only this safe
subset; RunPage shows it. Historical runs without these fields display unknown,
not an invented modern profile. Existing provenance/fingerprints are retained.

Real verification: semgrep_languages.py executes trusted JS/TS test input through
the full platform/Temporal/Linux runner and checks exact positive locations while
requiring no detections on safe controls. Juice Shop browser E2E runs all original
file contents from commit 266448aba68cd8ba5915f526a128da4fa7bc3f9f, using a
content-hash-verified ZIP_STORED repack (no removed files). Original ZIP is rejected
by unchanged ratio limit due to a highly compressible test PDF, with actionable UI.
ZIP remains an archive snapshot, not a GitLab exact-SHA snapshot.

Juice Shop run abe1d85c-8b4d-4074-91ce-3e12db2fb646 produced 8 observations;
543 scanned files and 12 syntax errors, including challenge codefix fragments.
Status/coverage correctly partial. Real login.ts/search.ts SQL flows are detected;
other signals include codefix examples and eval review warnings. Do not describe
all eight as independently confirmed exploitable vulnerabilities. Local evidence:
.local/evidence/juice-shop.json and juice-shop-finding.png. Full independent MVP
review remains outstanding; GitLab, multi-scanner, SCA and gate remain planned.
