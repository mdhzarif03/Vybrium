# API overview

JSON over HTTP. Authenticated routes take `Authorization: Bearer <session token>`. Tokens are stored server-side only as SHA-256 hashes. Credentials sent to the server are the derived `authHash`, never the master password.

| Method and path | Purpose |
|---|---|
| GET `/api/health`, `/api/config` | Liveness; public settings |
| POST `/api/auth/register` | Create account (sends KDF params, wrapped keys, authHash) |
| GET `/api/auth/prelogin` | KDF parameters for an email |
| POST `/api/auth/login`, `/logout`, `/logout-all` | Sessions |
| POST `/api/auth/verify-email`, `/resend-verification` | Email verification |
| POST `/api/auth/approve-device` | Complete new-device approval |
| POST `/api/auth/forgot-password`, `/recovery-material`, `/reset-password` | Recovery (key mode keeps vault; wipe mode erases it) |
| GET/PATCH `/api/account` | Profile and settings |
| POST `/api/account/change-password`, `/recovery-key`, `/delete` | Credential changes, deletion |
| GET `/api/sessions`; DELETE `/api/sessions/:id` | Session management |
| GET `/api/devices`; PATCH/DELETE `/api/devices/:id`; POST `/api/devices/:id/approve` | Devices |
| GET `/api/activity`, `/api/alerts`; POST `/api/alerts/read-all`, `/api/alerts/:id/read` | Login history and notifications |
| GET `/api/vault/status`; POST `/api/vault/sync` | Sync with revisions and a `seq` cursor; conflicts returned per item |
| GET `/api/vault/events` | Server-sent events notifying of remote changes |
| GET/POST `/api/backups`; GET `/api/backups/:id/download`; POST `/:id/restore`; DELETE `/:id` | Ciphertext backups |
| GET `/api/security/status`; POST `/api/security/breach-check` | Breach monitoring |
| GET `/api/extension/info` | Extension package versions and hashes |

Sync semantics: each item has a `revision`; a push with a stale base revision is rejected as a conflict and returned to the client for resolution. `vault_epoch` increments when a vault is wiped so clients drop stale local state. This summary is derived from the source in `server/src/routes/`; the source is authoritative.
