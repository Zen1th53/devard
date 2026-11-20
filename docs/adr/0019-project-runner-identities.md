# ADR 0019 — Project-scoped ASOC runner identities

2026-11-19. Scanner worker authentication is independent from GitLab Runner IDs.

## Decision

Replace ordinary shared runner bootstrap authentication with project-scoped
RunnerIdentity records. A project manager with credential:write, source:read and
scan:run:static can enroll a named identity and explicit static scanner capabilities.
Return a random credential once with Cache-Control:no-store; persist only SHA256.
Viewer/run readers see safe metadata, never credential/hash. No superuser shortcut.
Enrollment/rotation/revocation use session+CSRF and project authorization/audit.

A credential can lease jobs only in its own project. Client-claimed runner_id is a
cosmetic label, not authority: the saved attempt uses registered:<identity UUID>.
RunnerAttemptBinding captures identity and credential revision at lease creation.
The signed short-lived attempt capability includes both and the existing attempt,
fence and canonical runner identity. Every input/rules/redaction-key/report/
heartbeat/finalize request rechecks active identity, current credential revision,
project/scanner scope and responsible manager's current authority.

Callbacks lock Project, then RunnerIdentity, then the existing run/attempt locks.
Rotation/revocation use the same order. An already admitted callback completes
before revocation commits, or it is rejected afterward. Reads already streamed
cannot be recalled. Revocation does not pretend to erase previously committed
scanner evidence. No capability can be refreshed using an old credential.

Rotation replaces the credential hash and increments revision. Revocation is
irreversible for that row; register another identity instead. Both immediately
fence active bound attempts, record a diagnostic and requeue only if the existing
attempt budget remains; otherwise fail the job and aggregate the run. No old lease
is stranded until a callback arrives. First enrollment similarly fences legacy
attempts in that project. Existing lease/hard deadlines and reaper remain required.

A disabled/missing manager authority rejects callbacks immediately; ordinary lease
expiry/reaper recovers such attempts if no explicit identity rotation/revoke occurs.

## Transition and local runtime

APPSEC_RUNNER_ALLOW_LEGACY_BOOTSTRAP defaults false. When an operator explicitly
enables it for migration, the shared token can serve only projects which have never
had an enrollment record. A revoked registry does not restore bootstrap fallback.
Legacy attempt capabilities also require this flag and absence of any enrollment.

The daemon reads a private manifest of project identity IDs/tokens/capabilities and
polls round-robin. It executes no credential from project source and loads no API
URL from the manifest. HTTP redirects and environment proxies are disabled so
credentials cannot be forwarded to another endpoint. Production API origin requires
HTTPS; explicit localhost HTTP remains the development transport exception.

infra/dev/enroll_runners.py registers only project scopes the selected actor can
manage; it retains matching current credentials and writes mode0600
.local/runner-identities.json. resume_vm.py copies a runner-only private JSON into
the Linux guest and restarts the daemon. New projects require explicit enrollment;
registration is not inherited merely because a namespace owner exists. Repeating
the helper adds authorized scopes without rotating existing usable identities.

The local stand enrolled 66 authorized project scopes; all contacted the API through
the registered daemon. Legacy bootstrap was disabled in private runtime config and
an actual lease request with the old shared token returned403. Enrollment plaintext
never appeared in command arguments/output or tracked files.

## Verification

Integration tests exercise scope/role/CSRF, authority loss, no token/hash in GET,
first-enrollment fencing, every revoked callback, irreversible revoke, rotation,
retry budget and audit rollback. Existing execution regressions pass unchanged
except the fixture explicitly opts into its legacy authentication test path.
Runtime configuration tests reject malformed manifests and verify that HTTP302 does
not forward the credential and http_proxy does not reroute requests.

This identity is a trusted worker credential, not hardware attestation or a
sandbox escape boundary. A compromised enrolled runner can supply results inside
its project/scanner authorization; immutable profiles, parser validation, fences,
network isolation and operator credential protection remain separate controls.
