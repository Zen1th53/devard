# One-command Linux installation

Choose the method explicitly. Existing deployment methods remain available.

## Native full stack (existing default)

On Ubuntu 24.04 / Debian 13 with Docker running:

```sh
sudo ./devard up --domain security.your-company.tld
```

This prepares rootless workers on the host and requires systemd/cgroup v2.
The `up --native` alias remains supported. See [native starter](single-host.md).

## Optional VM appliance inside Docker

On a Linux Docker Engine (amd64/arm64):

```sh
./devard appliance up --domain security.your-company.tld
```

This needs no host Python, Podman, systemd or package manager. It runs a guest VM
inside an unprivileged Docker container. Software emulation can be slow; KVM is
optional. See [resources, one-command download and verification limits](portable.md).

[Docker-only Compose](docker.md) and [Kubernetes/Helm](kubernetes.md) are also retained.
