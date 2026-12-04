# Option 1 — native launcher with Docker Compose

This retains the existing deployment method. Python/OpenSSL run on the Linux host;
all control-plane services run in Docker. It does not install a new GitLab.

## Requirements

Docker Engine, Compose v2 with `--wait`, Buildx, Python 3.12+, OpenSSL, a real DNS
name, inbound 80/443, and outbound image/package registry access. Start with
4 CPU, 8–16 GB RAM, and 100 GB SSD; size scanners separately.

## Install

Download and verify the release archive and checksum, extract it, then:

    python3 -m infra.production.verify_release
    cp infra/production/config.example.json config.json
    chmod 600 config.json

Edit domain and admin_username. Keep auth_mode as local for password login.
Do not use local prototype passwords. Run:

    sudo ./devard deploy
    sudo ./devard native status
    sudo cat /var/lib/devard/initial-access.txt

Open your configured HTTPS domain, sign in, and change the generated password.
Then follow the [user/admin guide](../../infra/production/OPERATOR.md) and
[runner guide](../../infra/production/RUNNERS.md).

## Operations and upgrades

    sudo ./devard native logs
    sudo ./devard check
    sudo ./devard backup
    sudo ./devard native stop

Check validates Compose, not application functionality. Stop retains data.
Runtime and keys live under /var/lib/devard. Never commit this directory.
Back up Devard data, Temporal, CA material, and secrets; copy encrypted backups off-host.

Extract upgrades into a new directory, verify them, and run deploy using the same
state path. Do not run configure again or regenerate keys. Quiesce jobs and use a
maintenance window. Code rollback requires compatible database schemas.

See [full deployment operations](../../infra/production/README.md).
