# Isolated scanner runners

The Ubuntu `sudo ./devard up --domain DOMAIN` starter prepares the first project with
static/CodeQL/DAST workers and a private SonarQube service. See [single-host setup](../../docs/deployment/single-host.md).
`./devard deploy` and `up --control-plane-only` install the control plane. Connect executors and real scanner profiles
before running analysis. Adapter code is bundled; an unprepared scanner must not produce
a fabricated success.

## SAST / SCA / Secrets

On a separate Linux executor, install Python 3.12, rootless Podman, cgroup v2, seccomp,
and subuid/subgid mappings for a dedicated unprivileged user. Do not copy API runtime.json
or PostgreSQL credentials to this runner.

1. Extract the same release into `/opt/devard`.
2. Create a virtual environment and install dependencies as the runner user:
   `python3 -m venv .venv && .venv/bin/pip install --require-hashes -r requirements.production.txt`.
3. In the project's runners section, choose one-use token enrollment. Select a name
   and permitted scanners. Tokens expire after 15 minutes. Registration and admission
   are separate: check that an authorized member admitted the runner. Execute:
   `.venv/bin/python -m services.runner.register --api https://DOMAIN`.
   Enter the token at the hidden prompt. The persistent identity is stored in
   `~/.config/devard/identities.json` (0600); an existing file is not overwritten.
   Revoke unused tokens in the UI; revoke enrolled runners separately. If an exchange
   response is lost, issue a new token and revoke the unwanted identity.
4. Prepare `profile.json`: a pinned Semgrep profile plus `additional_scanners` for
   Gitleaks/Syft/Grype/Trivy/OSV/Checkov, rules, databases, and hashes. Match image
   platform to runner architecture; do not reuse ARM64 digests on x86_64 unchecked.
   Server profile paths are configured in `/var/lib/devard/runtime/runtime.json`,
   with mounted paths inside `/runtime`.
5. Copy `devard-runner.service` into `~/.config/systemd/user/`, set the API domain,
   enable `loginctl enable-linger USER`, then run
   `systemctl --user enable --now devard-runner`.

Preflight checks rootless execution, cgroups, and seccomp. Do not bypass them with
privileged mode. Use separate DAST identities/networks instead of giving a static
runner unrestricted corporate network access.

## DAST

Entrypoint: `python -m services.dast --api https://DOMAIN --identity /private/dast-identity.json`.
An administrator prepares isolation, pinned images/rules, and authentication bindings.
The user requests a target; a Security Approver authorizes scope; the runner checks
connectivity. Local Docker targets and existing environments use the approval workflow.
Do not share the API host's Docker socket.

## CodeQL / Sonar

The complete starter uses the normal `services.runner` API worker for CodeQL, including
registered project credentials, attempt fencing and revocation. Its `codeql` profile
contains a verified local `bundle_path`; the server selects the corresponding native
architecture. Never give this worker API database credentials. Sonar uses its own
project-scoped API worker and the rootless Podman compatibility socket.

The following entrypoints describe legacy/manual deployments, not the default starter:


CodeQL: `python apps/api/manage.py personal_codeql_worker --bundle /private/codeql-bundle.tar.gz --context DEDICATED-ENGINE`.
Sonar: `python -m services.sonar --config /private/sonar-worker.json`.

The legacy CodeQL worker uses the Django/storage backend and requires protected access
to control-plane dependencies. It is not installed inside the API Compose service
with its host Docker daemon. Use a separate trusted host or dedicated execution boundary,
a protected engine, network policy, and minimally scoped secrets. CodeQL requires
CLI/toolchains for the selected languages; Sonar requires SonarQube and build profiles.

GitLab templates/scripts live in `integrations/gitlab`. Validate an entire pipeline,
mandatory-engine failure, exact SHA, and Gate. This package does not install GitLab,
provide third-party licenses, or configure your corporate identity provider.

### Docker-managed starter executors

The additional `./devard docker up` deployment candidate uses non-root worker
containers with Docker socket access and temporary sibling scanner containers.
This is a trusted host-administrator management plane, not a rootless Podman
sandbox. The application containers and scanner containers have no engine socket.
See [full Docker deployment](../../docs/deployment/containers.md) for requirements,
commands, project enrollment boundaries and the exact verification status.
