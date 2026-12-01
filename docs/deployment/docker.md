# Option 2 — Docker-only host tooling

This option wraps the existing Compose deployment in a short-lived installer
container. Python, OpenSSL, and Compose tooling are inside that container.
Application services keep their existing isolation and persistent state layout.

## Requirements and boundary

Use a native Linux Docker host with a local Unix Docker socket, normally
/var/run/docker.sock. Extract the release on that host. Do not run this wrapper
on macOS/Windows or against a remote Docker context: source/state bind paths must
exist on the Docker daemon's own filesystem. Docker Desktop users can run the
native launcher inside their prepared Linux VM instead.

The trusted installer temporarily receives Docker-administrator access. That is
host-level authority, not a sandbox. The API, UI, and other long-lived control-plane
services never receive the socket. Do not run untrusted deployment bundles.

Internet access is required to build/download images and dependencies.
This is not an offline distribution and it does not auto-provision scanner profiles.

## Fresh installation

1. Verify and extract the release on the Docker host.
2. Copy infra/production/config.example.json to config.json and chmod 600.
3. Set a real domain, admin_username, and auth_mode: local.
4. Point DNS to the server and allow inbound 80/443.
5. From the extracted release, run:

       sh deploy/docker/devard-docker deploy

Run as a user who can access the Docker socket. The wrapper builds a tooling image,
mounts release sources read-only, creates the dedicated state directory through Docker,
and executes the same validated deployment lifecycle. No host Python is required.

Read initial credentials on the host:

    sudo cat /var/lib/devard/initial-access.txt

## Operations

    sh deploy/docker/devard-docker status
    sh deploy/docker/devard-docker logs
    sh deploy/docker/devard-docker check
    sh deploy/docker/devard-docker backup
    sh deploy/docker/devard-docker stop

For a different state directory, use the same value on every command:

    DEVARD_STATE=/srv/devard-state sh deploy/docker/devard-docker deploy

DEVARD_DOCKER_SOCKET selects a local socket path. DEVARD_INSTALLER_IMAGE can select
a trusted prebuilt tooling image; if unset, the wrapper builds deploy/docker/Dockerfile.
The installer is removed after each command. Service containers and volumes persist.
Do not delete volumes or rerun configure to reset authentication.

## Upgrade, recovery, and scanners

Back up before upgrading. Extract the new release separately and invoke the wrapper
with the original DEVARD_STATE. The data layout is shared with the native method,
but do not run both installers concurrently. Never transfer live state into Git.

Backup is not a complete Temporal/CA/secret backup; follow the native operational
instructions and rehearse recovery. Configure project users, integrations, admitted
runners, and DAST approvals through the normal UI.

Rootless Podman, scanner databases/rules, CodeQL toolchains, and SonarQube remain
executor-side requirements. The wrapper does not place nested privileged scanners
inside the API container. See [RUNNERS.md](../../infra/production/RUNNERS.md).
