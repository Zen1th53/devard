# Backup and isolated recovery

A successful restart is not recovery acceptance. Back up PostgreSQL metadata and
immutable objects consistently, and preserve the matching protected configuration,
integration credentials, signing keys, Temporal recovery data and SonarQube data
separately. The application backup records secret-file hashes, not their contents.
Encrypt copies stored off-host. Never commit these files or put them in a release.

## Create a backup

Use the existing `./devard backup` operation for a configured Compose deployment.
The bundle contains `database.dump`, immutable objects and a checksum manifest.
The application database role can read its own database; it should **not** receive
`CREATEDB` or superuser rights just to test recovery.

## Supply a separate PostgreSQL recovery profile

The restore/drill tool accepts `--target-db-env /recovery/database.json`.
The file must be an owner-only regular JSON file, readable by the recovery process.
Use a dedicated recovery server and credentials with permission to create isolated
recovery databases. The source application's privileges do not change.

```json
{
  "POSTGRES_HOST": "recovery-db.example.internal",
  "POSTGRES_PORT": "5432",
  "POSTGRES_USER": "recovery_operator",
  "POSTGRES_PASSWORD": "REPLACE_WITH_RECOVERY_SECRET",
  "PGSSLMODE": "verify-full",
  "PGSSLROOTCERT": "/recovery/postgres-ca.pem"
}
```

```sh
chmod 600 /recovery/database.json
```

The CA must be a regular file available inside the recovery container. Hostname
verification is mandatory. Credentials are passed to PostgreSQL clients through
the process environment, not command-line arguments or normal output.

From a container with the production runtime, protected configuration and backup
mounted, invoke the existing entry point:

```sh
python -m infra.production.entry backup restore \
  --backup /backup/BUNDLE \
  --target-db-env /recovery/database.json \
  --target-db appsec_restore_validation \
  --target-bucket appsec-restore-validation \
  --quarantine-activation
```

For a separate object-storage endpoint, also provide
`--target-s3-env /recovery/objects.json` using the existing protected S3 configuration
format. Both endpoints must be reachable from the recovery container, and their
trust roots must be configured. Mount recovery configuration read-only and the
backup directory writable so evidence can be recorded. Do not mount Docker's socket
into the API container to perform recovery.

For example, an operator with Docker Compose available can use the configured
production manifest (replace all host paths):

```sh
docker compose -p devard -f /var/lib/devard/compose.json run --rm --no-deps \
  -v /secure/backups:/backup \
  -v /secure/recovery:/recovery:ro \
  api backup restore --backup /backup/BUNDLE \
  --target-db-env /recovery/database.json \
  --target-db appsec_restore_validation \
  --target-bucket appsec-restore-validation \
  --quarantine-activation
```

The full Docker installer bundles Compose in its tooling image when the host does
not have the Compose plugin. Use that tooling container to execute this same Compose
operation, with the source/state/backup paths mounted at identical absolute paths.

## What verification establishes

The tool refuses an existing target database/bucket and disallows the source database
name. It checks the backup manifest and matching protected configuration before
restoration. It verifies table counts, object references, restored object bytes and
replays saved Gate decisions. Quarantine invalidates recovered runtime authorizations
before activation; review the generated evidence and re-enroll/re-authorize as needed.

`drill --backup /backup/NEW_BUNDLE --target-db-env /recovery/database.json` creates a
new backup, restores into random isolated names, verifies it and removes those
temporary database/bucket resources after success. Failed attempts retain their
recorded target names for operator diagnosis; inspect them before cleanup.

The December 4 Docker drill verified 85 tables, 62 objects and five Gate replays
against a separate TLS PostgreSQL container without changing production DB grants.
It used the same physical test host and a separate bucket on the source S3 endpoint.
That is **not** evidence of off-host disaster recovery, Temporal history restoration,
Sonar restoration or automatic failover. Test those against the intended recovery
infrastructure and record RPO/RTO before production approval.
