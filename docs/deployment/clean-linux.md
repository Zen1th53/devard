# One-command Linux installation

With Linux Docker Engine already running, use the [portable appliance guide](portable.md).
It needs no host Python, Podman, systemd or package manager. The default command is:

```sh
./devard up --domain security.your-company.tld
```

The guide also gives one Docker command that downloads and installs the source, so
manual cloning/extraction is unnecessary once that revision is published.
The portable method runs a Linux VM in an unprivileged container; software emulation
is slower than a native installation. Read the resource, networking and verification
requirements before deploying.

The earlier host-dependent installer is still available explicitly:

```sh
sudo ./devard up --native --domain security.your-company.tld
```

That method requires Ubuntu 24.04 / Debian 13, systemd and cgroup v2 and prepares
rootless worker dependencies on the host. Docker must already be running.
