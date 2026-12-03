# Capacity, additional nodes and load distribution

Start with the single-host installation. Add capacity when measurements show queue
wait, CPU, memory, I/O or database pressure. Scanner throughput and API availability
are different problems; scaling one does not automatically solve the other.

## Supported first step: add independent scanner nodes

A runner is a worker process plus its isolated execution runtime. It polls Devard
for authorized work. No load balancer needs to send HTTP requests into runner nodes.
Several admitted workers can claim different jobs from the same queue; lease ownership
and fencing prevent an old attempt from publishing as the current attempt.

1. Provision a dedicated Linux node with CPU/RAM sized for its intended engines.
2. Permit outbound HTTPS to Devard and approved image/database registries. Keep the
   Devard database, CA private keys and Docker socket off the runner node.
3. Install the matching release and rootless runtime prerequisites from
   [RUNNERS.md](../../infra/production/RUNNERS.md).
4. In the project, create a one-use runner enrollment token. Choose only the engines
   prepared on that node. Register it with `python -m services.runner.register --api https://YOUR_DOMAIN`.
5. Review and admit the runner using the normal project authorization flow.
6. Copy the **non-secret scanner profile** and prepare the exact images/rules/database
   versions it references. Never copy the first node's identity file: each worker gets
   its own identity so revocation, audit and capacity remain independent.
7. Install the runner user service with a unique runner ID and private workspace.
8. Confirm heartbeat, run a known project scan, and inspect engine outcomes/coverage.
9. Submit several independent jobs and confirm different runners claim them. A single
   scan may have dependency stages that cannot run in parallel.

Project scope remains enforced: each identity belongs to one project. Pool selection
helps administrators organize compatible workers and network zones; it does not grant
cross-project access. A network-zone label does not configure host firewall rules.

## Concurrency and sizing

The standard static worker executes one job at a time. Raising a UI concurrency limit
alone does not create more worker processes. Add independent workers with unique
identities/workspaces, subject to the server's configured admission/capacity limits.
Do not run two workers against the same workspace lock.

Use queue age, execution duration, scanner RSS, disk pressure and failure rates to
choose capacity. Leave headroom for the OS and databases. Increasing worker count while
keeping the same memory budget can produce OOM failures rather than higher throughput.
CodeQL builds and Sonar analysis require separate sizing and toolchains.

For DAST, place runners in the appropriate network zone and retain the target's
approved network/API scope. Additional nodes must not multiply the agreed target RPS
without reviewing aggregate load. Never use capacity tuning to bypass target approval.

## Draining and replacing a worker

Pause the identity in Devard to stop new assignments. Let active work finish and verify
no in-flight jobs remain, then stop its service. Register and validate the replacement
with a new identity. Revoke the old identity when no longer needed. Do not copy its token
to multiple hosts. For an urgent compromise, revoke immediately and review interrupted
attempts; normal retry/fencing rules still apply.

The installer-created runner is project-scoped too. After external nodes have passed
acceptance, pause it and disable its `devard-starter.service` user service to reclaim
resources on the application host. Use `./devard up --control-plane-only` for subsequent
application upgrades if the built-in runner has intentionally been retired.

## More capacity on the application host

Increase VM CPU/RAM/disk, monitor again, then adjust per-service resource limits in the
maintained deployment configuration through a reviewed change. Restart in a maintenance
window and verify migrations, queues, storage and a real scan. Avoid editing generated
compose.json as the only copy of a change: the installer regenerates it.

The API currently starts two Uvicorn worker processes per API container. This is process
concurrency on one host, not a multi-node high-availability deployment. The frontend
reverse proxy is the HTTPS entry point; PostgreSQL and the object store stay private.

## Multiple API nodes and an external load balancer

**The current packaged Compose and Helm deployments do not provide a tested multi-node
control plane.** The Helm chart pins services to one node because integration/runtime
files use shared RWO storage. Do not remove nodeName, set replicas arbitrarily or point
a load balancer at independently initialized installs: they would have separate state.

Before deploying several API nodes, an administrator/engineering team must design and
validate all of the following:

- A shared, backed-up PostgreSQL service with defined failover and migration ownership.
- Shared durable artifact storage; identical session/crypto keys and trusted CA material.
- Central distribution/versioning of mutable integration configuration, replacing the
  current node-local file dependency.
- A supported Temporal topology and independent orchestration/source-fetching workers.
- One external HTTPS hostname, load-balancer health checks, correct proxy/CSRF settings
  and trusted network edges. Backend services must not be exposed publicly.
- A single controlled bootstrap/migration job, compatible rolling upgrades and rollback.
- Tests for node loss during upload, login, job leasing, artifact publication and Gate
  evaluation; measured recovery time and off-host backup restoration.

There is intentionally no `--scale api=3` production recipe here: it would conceal
unresolved shared-state and recovery requirements. Adding scanner nodes is supported
without this migration; multi-node control-plane HA is a separate deployment project.

## Administrator acceptance checklist

- Each node has a unique identity, visible project scope and recent heartbeat.
- Unauthorized projects and revoked identities cannot lease or publish jobs.
- Losing a worker does not create an incorrect PASS or duplicate accepted results.
- Queue latency improves under measured load; resource limits remain enforced.
- DAST traffic stays within approved destinations and aggregate load.
- Alerts cover queue age, failed jobs, storage/database capacity and node health.
- Backup restoration has been tested independently of the running installation.
