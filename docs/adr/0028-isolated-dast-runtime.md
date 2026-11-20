# ADR 0028 — Approved isolated DAST and environment provenance

2026-11-20. The first dynamic slice executes real Nuclei 3.11.1 and ZAP 2.17.0
baseline checks on an approved local HTTP fixture. DAST runs are not code snapshots;
DastRun/DastOccurrence preserve target, target revision, auth context, engine profile,
immutable normalized evidence and report/finalization hashes. Findings share the
project triage registry while preserving separate HTTP occurrences. Deployment-to-Git
mapping remains unknown; neither HTTP 200 nor a DAST PASS authorizes a code merge.

## Scope and authority

An operator provisions a mode-0600 network/engine/auth binding. A Maintainer chooses
that project-bound reference; the API does not probe an arbitrary caller URL. A
separate Security Approver authorizes the target with a reason. Authenticated scans
require authprofile:use for both the initiating user and the worker credential issuer.
Credentials remain private refs; the scoped lease discloses only its target's auth
profile to the enrolled trusted worker. Worker issuers and worker hosts are a trust
boundary; this does not attest an arbitrary host controlled by a malicious issuer.

The worker uses its own project-scoped registered identity. Leases carry short-lived
signed run/runner/target revisions. Each callback serializes Project -> Runner -> Run,
refetching state after locks, checking current authority/target/configuration proof,
revocation and deadline. Rotation/revoke fences active DAST without an automatic
retry. Cancellation cannot be overwritten by a waiting completion. Full envelope
validation precedes writes; a nested transaction rolls ingestion back on validation
or audit failure. Repeated identical finalization is idempotent; another envelope
conflicts. Historical occurrence severity is immutable; recurring findings update
last_seen, reopen resolved findings and conservatively preserve maximum severity.

## Physical network and execution boundary

Rootless Podman uses a dedicated internal network with exactly the approved target
peer, no published target ports, no additional target network, immutable engine
images, resource/deadline limits, read-only root, bounded writable output and no
engine socket. Runtime verifies image architecture/digest and reviewed rule pack.
Actual negative tests deny host/API, metadata and external egress, and an unexpected
network peer. No source build, shell supplied by a project, arbitrary scanner argv,
external templates, browser automation or active exploit runs are accepted.

Nuclei uses reviewed HTTP templates and bounded concurrency/rate. A shared quiet
window separates status/identity probes and the paused main engine. ZAP receives
explicit approved GET paths through a same-container trusted origin/path/method/RPS
proxy; HEAD/OPTIONS/other methods cannot reach the target. It performs passive
analysis only. Bearer/cookie identity is checked before, periodically during, and
after scanning; wrong identity fails closed. Credentials and raw HTTP traffic are
not persisted or logged. Normalized report text is bounded and redacted before
persistence. Application auth secret values never enter browser metadata.

OpenAPI 3 JSON is size/depth bounded. External references, foreign server origins,
callbacks/webhooks are rejected. Unsupported verbs, parameterized/unresolved paths
and references produce partial coverage, not a complete API audit. The implemented
runtime supports the fixed approved HTTP fixture origin. Enterprise HTTPS, arbitrary
network boundaries, form/OIDC login, active attacks, guided scenarios and Nikto are
not enabled by this ADR; TLS proxy/firewall and target-specific authorization work
must precede their activation.

## Verification

`.local/evidence/dast-runtime.json`: both actual native ARM64 engines, positive
bearer/cookie identity, expired credential denial, cancellation cleanup, origin/
network/method boundaries and measured rates (Nuclei 1 RPS about 0.998s minimum gap;
ZAP 5 RPS about 0.197s). Periodic identity expiry is enforced by code and unit tests;
this does not claim a separately observed real mid-scan session-expiry event.

`.local/evidence/dast-control-plane.json`: actual API -> separate registered worker
-> Nuclei health/baseline -> ZAP baseline -> unified Findings. Nuclei reports one and
ZAP six real observations on the intentionally misconfigured fixture. Target-only
gate and its pure replay are verified separately (ADR 0026); healthcheck is not a
baseline and does not satisfy gate coverage. Desktop/mobile browser verification
checks target/auth metadata, gate scope, result drawer and absence of credentials.

## Проверка HTTPS и импорт OpenAPI

Для привязки к `https://appsec-target:8443` оператор задаёт публичный PEM доверенной CA в поле `tls_ca_pem` приватной конфигурации сети. Хеш CA входит в доказательство привязки. Для этой цели API принимает только `scanner=zap`, `mode=healthcheck`. Python-коллектор в закреплённом образе проверяет цепочку сертификатов, имя хоста и TLS ≥ 1.2 при каждом соединении. Поддерживаются ранее утверждённые Bearer/Cookie-профили. Такой запуск даёт результат доступности. Для target gate нужны отдельные полные baseline-запуски. В изолированном Linux-контейнере `python3 -m tests.e2e.dast_tls_health` проверяет доверенную и чужую CA и истечение сессии во время healthcheck.

Цель принимает спецификацию OpenAPI 3 в JSON или YAML. YAML до 512 KiB обрабатывается с пределами глубины и количества узлов. Дубли полей, ссылки YAML, пользовательские теги и неоднозначные ключи отклоняются. После нормализации действуют общие проверки origin на уровнях документа, пути и операции. Оператор видит количество доступных GET и причины пропуска. Операции с входными параметрами, телом, ссылкой на описание или шаблоном пути дают неполное покрытие. Для GET с исключённым путём также действует этот предел. Учитываются только результаты с разрешённых маршрутов. Привязки со спецификацией, содержащей пути, требуют нового baseline для текущего PASS после изменения обработки путей.
