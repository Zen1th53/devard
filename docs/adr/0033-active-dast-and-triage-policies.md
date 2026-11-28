# Active DAST, API workflows and triage policies

## Implemented boundaries

DAST runs retain the approved target revision, authentication reference, pinned scanner profile, binding fingerprint and deployment evidence. Active scanning is a distinct mode. It cannot satisfy a baseline gate accidentally. CI may explicitly pin `ci_scan_mode: active` and `ci_scanners: [nuclei, zap, nikto]` in the operator binding; the deployed repository, commit SHA and image must still match the CI source run. A partial scan, expired identity or changed binding prevents a passing gate.

ZAP active crawls the approved context and enables all installed active rules with INSANE attack strength and LOW alert threshold. Nikto uses its native database. Nuclei uses the pinned official HTTP template tree and selectable groups. Engine files and rule profiles are hashed. A read-only engine mount is separate from per-attempt private configuration and reports.

All active engines access a reverse gateway within their isolated container. The gateway injects approved authentication, verifies session identity, rate-limits every forwarded request, validates TLS at the real target, bounds bodies/responses and blocks destinations outside the approved origin. Encoded paths and dot segments cannot bypass configured exclusions. Network isolation independently prevents host, metadata and internet access. Callbacks and Interactsh are disabled. CONNECT tunnelling is rejected.

OpenAPI compilation supports GET, POST, PUT, PATCH, DELETE, HEAD and OPTIONS, internal schema references, path/query/header inputs and JSON/form/text/XML bodies. Ordered workflows preserve repeated method/path requests with different bodies. Postman v2.1 imports literal variables, query parameters, headers, raw and URL-encoded bodies. Authentication belongs to the target profile. JavaScript scripts, dynamic variables and multipart/binary uploads are not implemented; unsupported coverage is not reported as complete. Response JSON/header extraction, typed substitution, assertions and cleanup are implemented by the versioned API workflow editor; see [API workflows](../dast-api-workflows.md).

Timeouts produce partial coverage while preserving findings when the engine provides a report. Unrated Nikto findings stay Unknown. Configured template/rule counts describe the selected engine inventory, not a guarantee that every rule completed or applies to the target.

## SLA and escalation

A versioned project policy overrides the organization policy, followed by defaults. Policies configure severity points, risk weights, suggested SLA days, notification enablement and escalation days. Writes require the relevant role, expected revision and an audit reason. History is durable.

Persisted finding deadlines remain explicit analyst decisions. Suggested deadlines use the effective policy. Every 30 seconds the orchestrator checks overdue active findings in bounded rotating pages. The assignee receives an in-app notice; later stages also reach project analysts/managers. Delivery is idempotent for recipient, finding assessment, deadline and escalation stage. Access is rechecked when listing or acknowledging notices. Email, chat delivery and automatic reassignment are not implemented.

## Dependency evidence

Finding enrichment follows actual resolved edges in npm lockfiles, CycloneDX, Cargo.lock, uv.lock, Poetry, Composer and NuGet assets. Multiple ambiguous package versions are not guessed. An absent root/edge leaves dependency type unknown. Maven/Go native resolution evidence can be uploaded by the authenticated exact CI run. External SBOM and registry image inputs are implemented as separate source workflows. Missing resolved edges remain explicitly unknown.

## Local acceptance

- `tests/e2e/dast_active_runtime.py`: real isolated Podman engines, authenticated GET/POST/PUT/PATCH/DELETE and observed RPS.
- `tests/e2e/dast_control_runtime.py --active`: API, registered worker and persisted findings.
- `tests/integration/test_ci_environment.py`: baseline and active commit-bound CI contracts; fixture evidence is not a real deployed-commit acceptance test.
- `tests/integration/test_triage_policies.py`: inheritance, revision conflicts, roles and idempotent escalation.
- `tests/e2e/triage-policy.spec.ts`: policy editor and inbox against the real API.

Private runtime evidence is stored under `.local/evidence`; credentials and vendor binaries are not committed.

## Local preparation

After creating the existing dedicated isolated DAST fixture:

```sh
.venv/bin/python infra/dev/prepare_active_dast.py nikto --enable-active
.venv/bin/python infra/dev/prepare_active_dast.py nuclei
.venv/bin/python infra/dev/enroll_dast_runner.py --active
```

If the GitHub archive endpoint is unavailable, Nuclei preparation accepts `--template-checkout PATH` for an unmodified official sparse Git checkout containing `http`, `helpers` and the license. The commit and all copied files are hashed. The explicit `--enable-active` flag adds `allowed_modes: [active, workflow]` and the verified ZAP active profile only to dedicated local fixture bindings. Other deployments require operator configuration. These settings are bound to each run's fingerprint.

## Excluded scope

Automatic patches and automatic MR creation are excluded by the user's instruction. Linking an existing fix MR remains available.

ZAP API calls follow the [official API reference](https://github.com/zaproxy/zaproxy/wiki/ApiGen_Full).

## Git line attribution

The source viewer can explicitly request `/findings/{id}/line-history` using a recorded snapshot, path and line. It reuses source authorization and finding/snapshot membership checks. The current project-bound GitLab connection and allowed ref are required. The request uses the snapshot's exact commit SHA, and the returned blame line must equal the stored source before commit attribution is shown. Source text, commit messages and author email do not cross this endpoint.

The UI calls this the last change of a line. It never equates blame or scanner first-seen time with confirmed introduction of a vulnerability. That stronger claim requires successful, comparable analysis of historical revisions. ZIP snapshots and changed/unauthorized bindings return an explicit unknown state. Fork history requires its own matching authorized repository binding.

The endpoint follows the [GitLab repository files API](https://docs.gitlab.com/api/repository_files/). Real local evidence is `.local/evidence/git-line-history.json`; `tests/e2e/finding-history.spec.ts` opens the corresponding commit attribution in the actual UI.

## CodeQL Rust

Rust Cargo projects now participate in the common CodeQL language/profile selection, including CI. Rust files without a containing Cargo manifest remain explicitly uncovered. The existing private bundle supplies the Rust extractor and 31 security-and-quality rules. A pinned Linux/arm64 Rust 1.100.0 SDK is verified against the official SHA-256 before staging. Rust extraction receives original Cargo metadata, vendored dependencies, assets and build inputs in the bounded source snapshot; Cargo network access is disabled. Build scripts/procedural macros may execute inside the existing unprivileged, network-isolated container. Kotlin extraction has separate real runtime evidence; project build commands and Sonar.NET build mode are implemented. Sonar.NET has real native ARM64 executor acceptance (`sonar-dotnet-runtime.json`): build, upload and CE SUCCESS; profile selection for UI/CI is tested separately, not claimed as a full GitLab pipeline acceptance. The Swift macOS runner is implemented, but this host runs unsupported macOS 27; real acceptance requires a compatible macOS/Xcode runner.

`tests/e2e/codeql_rust_runtime.py` exercises real source ZIP verification/staging, SDK installation, extraction and SARIF query execution in Docker. Evidence is `.local/evidence/codeql-rust-runtime.json`. SDK archives and transfer fragments are not repository artifacts. The official distribution is pinned to [Rust 1.100.0](https://static.rust-lang.org/dist/2026-11-12/channel-rust-stable.toml); the installer rejects altered bytes regardless of download mirror.

## Project environments

The new project-level wizard, selected-runner provisioning, controlled existing-endpoint gateway, immutable templates, checks and approval lifecycle are documented in [Project environments](../project-environments.md). This outer CONNECT gateway permits only the approved destination; the inner active-scanner reverse gateway described above continues to reject arbitrary CONNECT requests.
