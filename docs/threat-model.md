# Threat model

**Status: authored alongside the code, not externally reviewed.**

## Protected assets
Vault contents (credentials, notes, TOTP secrets), the master password, the vault key, the recovery key.

## Adversaries and outcomes

| Adversary | Result |
|---|---|
| Passive network observer | Sees only TLS traffic. Without TLS (plain HTTP) the observer sees ciphertext and `authHash`; deploy over HTTPS |
| Server database leak | Attacker gets ciphertext and wrapped keys. Offline guessing of the master password is possible; PBKDF2 slows it, a strong password defeats it |
| Honest-but-curious operator | Cannot read vault contents; can see account email, activity timing and item counts |
| Malicious operator serving altered web code | **Can** steal the password the next time it is typed in the web app. Mitigation: use the extension, or self-host and control deployment |
| Malicious web page vs. extension | Content scripts receive no secrets by default; credentials go only to the top frame whose URL matches the saved login; fill requires a trusted user click |
| Phishing look-alike domains | Matching uses registrable domains and rejects https to http downgrade; users can still be tricked on lookalikes that they accept manually |
| Stolen unlocked device | Out of scope beyond autolock |
| Malware on the user's device | Out of scope; a keylogger defeats any password manager |
| Online password guessing against the server | Rate limiting and account lockout |

## Known limitations
- No independent audit.
- Rate limiter and lockout counters: the rate limiter is in memory and resets on restart; it is per process, so it is not suitable for multi-instance deployments.
- URL matching ignores ports.
- Password strength is a heuristic.
- Passkeys are stored as records only.
- Firefox build has not been run in a real Firefox.
- Extension polls for sync about once a minute.
