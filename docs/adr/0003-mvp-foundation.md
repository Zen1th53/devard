# ADR 0003 — foundation для Static MVP

Этап 0 принят отдельно для e315064ddf3c…; его исходники заархивированы до изменений.
Текущий MVP foundation — новая ревизия, старый independent PASS к ней не относится.

Одна организация по умолчанию, модель допускает несколько. Проект принадлежит
организации и необязательной группе; parent-группы только той же организации,
циклы/глубина проверяются. Роли складываются, inherited group permissions
вычисляются централизованно; is_superuser не даёт содержимое проектов.
Org/Group Owner управляет namespace, но не получает source:read автоматически.
Project Owner не получает независимое waiver approval. Last direct Owner protected.
Group administration UI и invite/onboarding остаются дальнейшим шагом foundation.

Keycloak26.8.2 и Temurin25.0.5+8 скачаны в .local с проверкой SHA256. Authlib
authorization code + PKCE/state/nonce/JWKS signature/audience/issuer. Пользователи
связываются только issuer/sub; email/username не используются для account merge.
JIT default off. Demo identities явно provisioned. OIDC-only отвергает local
password и прежние local sessions. App session HttpOnly/SameSiteLax, TTL1h;
local HTTP только loopback с явным dev flag. RP logout завершает app session и
направляет в IdP logout; token hint не хранится, возможен IdP confirmation.

SSE отдаёт только allowlisted status metadata из durable outbox, поддерживает
Last-Event-ID; membership/is_active/session existence проверяются каждые5s.
Нет raw logs/source в event payload. REST polling остаётся fallback.

Artifact bytes port: local либо S3, без runtime fallback при недоступном S3.
SeaweedFS4.54 на loopback, signed credentials в .local, не в БД/argv/browser.
Snapshots/reports immutable conditional PUT, path keys generated server-side;
S3 responses bounded. Перед cutover все18 старых объектов сверены SHA256,
local originals сохранены. Новый реальный scan проверен как S3-only.
Native storage telemetry отключена. Scanner не получает S3/IdP/DB credentials.

Проверки foundation: unit21, PostgreSQL23; реальный OIDC Owner create group/project,
grant/revoke и Viewer deny; ZIP→real Semgrep→S3/PostgreSQL→UI; fresh OIDC read после
control-plane restart; real SSE/replay/logout. HTTP406 для EventSource найден и
исправлен реальным тестом, app-only logout заменён на RP-initiated logout.

Это локальный development/pilot foundation, не завершённый Static MVP и не
production certification. Temporal, дополнительные scanners, GitLab exact SHA,
SBOM/lifecycle/gate и финальная независимая приёмка остаются по mvp-plan.md.
