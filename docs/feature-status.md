# Feature status

Mapped against the original feature specification. "Implemented" means code exists and is covered by at least one automated test or the browser e2e; it does not mean audited.

| Area | Status | Notes |
|---|---|---|
| Registration, login, logout | Implemented | Email verification available; enforced only when SMTP is configured |
| Forgot password / recovery | Implemented | With the recovery key the vault is kept; without it the vault is wiped (by design, zero-knowledge) |
| Master password change | Implemented | Re-wraps the vault key; other sessions are revoked |
| Profile, sessions, devices, trusted devices | Implemented | New-device approval flow included |
| Login history, security notifications | Implemented | In-app activity log and alerts; email only through SMTP |
| Account deletion | Implemented | |
| Encrypted cloud sync | Implemented | Per-item revisions, SSE live updates in the web app |
| Offline access | Implemented | Web: encrypted IndexedDB + service worker. Offline edits queue and sync later |
| Conflict detection/resolution | Implemented | Policies: keep both, newest wins, manual |
| Backups | Implemented | Server-side ciphertext snapshots with retention; user-side encrypted export/import; CSV import/export (CSV is plaintext) |
| Dashboard, extension download page | Implemented | |
| Extension: save/update, autofill, TOTP, locking | Implemented | Autofill needs a user click by design. Verified in real Chromium; Firefox build not tested in a real browser |
| Vault, folders, tags, favourites, history | Implemented | Popup cannot edit folders/tags |
| Password generator, strength | Implemented | Strength is a heuristic estimate, not a guarantee |
| Reused / weak / old / insecure-URL detection | Implemented | |
| Password-change reminders | Partial | Shown as "old password" findings; no scheduled notifications |
| Passkeys | Partial | Stored as records with indicators only. No passkey creation, autofill or authenticator-provider role |
| Authenticator (TOTP, QR import) | Implemented | RFC 6238 vectors tested. HOTP and steam codes not supported |
| Breach monitoring | Partial | Password exposure via HIBP k-anonymity (client-side) works. Email-breach monitoring needs a paid `HIBP_API_KEY` and was tested only against a mock |
| Security score and recommendations | Implemented | |
| Digital identity map | Implemented | Dependencies from login emails and recovery links; single points of failure flagged |
| Zero-knowledge / E2EE | Implemented, unaudited | See crypto-design.md |
| Threat model, crypto docs | Provided | Written by the authors of the code, not reviewed externally |
| Security advisories / disclosure policy | Provided | Policy only; no advisories exist yet |
| Settings | Implemented | |
| Self-hosting, API docs, contributing, roadmap | Provided | No Docker image published; a Dockerfile is included, untested here |
| Internationalisation | Partial | English plus partial Bengali navigation |
| Native mobile/desktop apps, hardware keys, team/family sharing, emergency access | Not implemented | Future work |
| Independent audit, reproducible builds | Not done | Extension zips are deterministic, which is weaker than a reproducible-build attestation |
