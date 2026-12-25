# Admin API & Privacy Hardening

Operational controls and privacy primitives keep deployments manageable without weakening the blind-server guarantee.

## Key Capabilities

- **Admin API (`/v1/admin/*`):** Off by default (`admin.admin_enabled = false`); constant-time bearer token verification with `Admin` and read-only `Operator` roles.
- **Admin Web Console (`apps/admin-web/`):** React/Vite console reusing `@stentor/ui` tokens, keeping tokens in `sessionStorage` only.
- **GDPR-style account lifecycle:** Self-service metadata export (`GET /v1/account/export`) and confirmed cascade deletion (`DELETE /v1/account`).
- **Privacy primitives:** Optional sealed sender, opt-in HMAC-SHA256 message franking (with honest trade-off notes), and tamper-evident SHA-256 hash-chained `audit_log`.

Read the full reference: [docs/features/admin-privacy.md](../../../features/admin-privacy.md).
