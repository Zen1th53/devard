# Deployment verification — 2026-12-01

## Passed

- Kubernetes: fresh installation into an empty namespace with new PVCs on a local kind cluster.
- All nine Deployments ready; bootstrap, Temporal schema, migration and initialization Jobs complete.
- Helm revision 2 upgrade completed with the original persistent configuration and credentials.
- Traefik ingress with a locally trusted test certificate: HTTPS UI, anonymous session, password login, project list and logout passed.
- Docker-only tooling image built on a native Linux VM; configuration generated and Compose configuration validation passed without host Python.
- Chart lint and generated-resource consistency checks passed.

## Not certified by these checks

- Kubernetes CNI enforcement: the test cluster did not enforce NetworkPolicy. Use an enforcing CNI and test denied connections before production.
- Public DNS/ACME, storage disaster recovery, HA, multi-node scheduling and load testing.
- Full Docker-only service rollout: this run validated tooling/configuration without replacing the existing Docker deployment.
- Every real scanner, GitLab pipeline and SSO flow on this new Kubernetes installation.
- Native Kubernetes scanner Jobs or automatic runner/toolchain provisioning; these are not implemented by this chart.

This release is a deployment candidate, not a production-readiness certificate.
