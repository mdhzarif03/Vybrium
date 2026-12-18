# Vybrium

**Your digital identity. Fortified.**

Vybrium is an open-source personal digital security platform with a web app and a browser extension (Chrome, Edge, Firefox). It combines four pillars: a password manager, a TOTP authenticator, security intelligence, and a digital identity map that shows which accounts depend on which.

> **Status: v0.1.1, unaudited.** This is a working implementation with automated tests, but it has **not** had an independent security review. Do not rely on it for secrets you cannot afford to lose until it has been reviewed. See [Feature status](docs/feature-status.md) for exactly what is and is not implemented.

## Quick start

Requires Node.js 22.13 or newer. There are no runtime dependencies to install.

```
npm start            # http://localhost:8787
npm test             # unit + integration tests
npm run build:extension   # writes dist/extension/{chrome,edge,firefox}/ and .zip files
```

Open http://localhost:8787 and register. On first run the mail transport is `console`: verification and reset emails are printed in the server log, and email verification is not enforced. Configure SMTP (see [self-hosting](docs/self-hosting.md)) to change this.

Zero-knowledge works only over a trustworthy channel. Serve the app over HTTPS in any real deployment.

## Layout

| Path | Contents |
|---|---|
| `shared/` | Crypto, vault, sync engine, TOTP, generator, analysis, identity graph (used by web app and extension) |
| `server/` | HTTP API (plain `node:http`, `node:sqlite`) |
| `web/` | Web app (plain ES modules, no build step) |
| `extension/` | Manifest V3 extension source |
| `scripts/` | Extension build, release packaging, syntax check |
| `test/` | Node tests plus Playwright end-to-end scripts |
| `docs/` | Design, threat model, API, self-hosting, roadmap |

## Tests

`npm test` runs 40 tests (shared logic, server, extension core). Two browser end-to-end scripts need Playwright and Chromium: `node test/e2e-web.mjs` and `node test/e2e-extension.mjs`.

## License

MIT for Vybrium. Third-party: EFF large wordlist (CC BY 3.0), jsQR 1.4.0 (Apache-2.0), Geist and Geist Mono fonts (SIL OFL 1.1, self-hosted in `web/fonts/`). See [LICENSE](LICENSE).
