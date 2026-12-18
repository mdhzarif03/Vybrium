# Contributing

- Node 22.13+, no build step. `npm test` and `npm run lint:syntax` must pass.
- Keep the server free of runtime dependencies unless there is a strong reason.
- Never log, store or transmit the master password, vault key or recovery key. Server-side code must only ever see ciphertext and `authHash`.
- Security-sensitive changes (crypto, auth, sync, extension messaging) need a test and a note in the PR describing the threat considered.
- No `innerHTML` in the web app or extension; use the `h()` helpers.
- Report vulnerabilities privately (see SECURITY.md).
- By contributing you agree to license your work under MIT.
