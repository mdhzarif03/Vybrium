# Self-hosting

## Run
```
node --version          # >= 22.13
npm start
```
State lives in `VYBRIUM_DATA_DIR` (default `./data`): the SQLite database and backups. Back this directory up.

## HTTPS
Put a reverse proxy (Caddy, nginx, Traefik) in front and terminate TLS. Set `PUBLIC_URL=https://your.domain` and `TRUST_PROXY=true` so client IPs are read from `X-Forwarded-For`. Only set `TRUST_PROXY` when a proxy you control is actually in front, otherwise clients can spoof their IP.

The extension only accepts `https://` server URLs (plus localhost for development).

## Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `PORT`, `HOST` | 8787, 0.0.0.0 | Listen address |
| `PUBLIC_URL` | http://localhost:8787 | Used in emails and links |
| `VYBRIUM_DATA_DIR` | ./data | Database and backups |
| `VYBRIUM_DB_PATH` | `<data>/vybrium.sqlite` | Override DB file |
| `VYBRIUM_DOWNLOADS_DIR` | ./dist/extension | Where built extension zips are served from |
| `REGISTRATION_OPEN` | true | Set false after creating your accounts |
| `SMTP_URL`, `MAIL_FROM`, `MAIL_TRANSPORT` | console | SMTP needs `npm install nodemailer` |
| `REQUIRE_EMAIL_VERIFICATION` | true with SMTP, else false | |
| `KDF_ITERATIONS`, `MIN_KDF_ITERATIONS` | 600000, 300000 | PBKDF2 settings |
| `TRUST_PROXY`, `CORS_ORIGINS` | false, empty | |
| `SESSION_DAYS`, `TRUSTED_SESSION_DAYS` | 7, 30 | |
| `AUTO_BACKUP_INTERVAL_HOURS`, `BACKUPS_KEEP` | 6, 10 | Ciphertext snapshots |
| `HIBP_API_KEY`, `BREACH_MONITOR_INTERVAL_HOURS` | none, 24 | Email-breach monitoring (paid HIBP key) |
| `MAX_BODY_BYTES` | 8 MiB | |
| `RATE_LIMIT_AUTH_PER_MIN`, `RATE_LIMIT_API_PER_MIN` | 10, 600 | |
| `LOCKOUT_THRESHOLD`, `LOCKOUT_MINUTES` | 10, 15 | |
| `CHROME_STORE_URL`, `FIREFOX_STORE_URL`, `EDGE_STORE_URL` | empty | Shown on the download page |
| `RUN_JOBS` | true | Background backups and breach checks |

## Extension distribution
`npm run build:extension` creates the zips in `dist/extension`; the web app's download page serves them with SHA-256 sums. Before publishing to a store, change the Firefox `gecko.id` in `scripts/build-extension.js` (currently a placeholder).

## Docker
A `Dockerfile` is included (Node 22 slim). It has not been built or tested in the environment where this release was prepared.
