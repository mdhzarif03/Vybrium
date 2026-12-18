# Cryptographic design

Implemented in `shared/crypto.js`, using only WebCrypto. **Not independently reviewed.**

## Keys

1. `masterKey = PBKDF2-HMAC-SHA256(NFKC(password), salt = "vybrium:kdf:v1:" + lowercase(email), iterations)`; default 600,000 (server enforces a minimum, default 300,000).
2. HKDF-SHA256 splits it into two independent values: `authHash` (sent to the server) and `wrapKey` (never leaves the device).
3. A random 256-bit `vaultKey` is generated at registration. It is stored on the server only wrapped (AES-256-GCM) by `wrapKey` and, separately, by a key derived from the recovery key.
4. The server stores a scrypt hash of `authHash`, so a database leak does not directly yield a login credential.

## Records

Each vault item is JSON encrypted with AES-256-GCM under `vaultKey`, random 96-bit IV, with additional authenticated data `vybrium:item:<id>`. This binds a ciphertext to its id, so the server cannot swap one item's ciphertext for another's. Format: `v1.<iv>.<ciphertext>` (base64url).

## Recovery key

52-character Crockford base32 encoding of 32 random bytes (256 bits of entropy), shown once at registration and on rotation. It wraps the vault key independently. Losing both the password and the recovery key means the data is unrecoverable.

## What the server sees

Email, KDF parameters, wrapped keys, ciphertext blobs, item ids, revisions, timestamps, sizes. The test suite dumps the database after use and asserts that no plaintext credentials appear.

## Known limits

- The server delivers the web app's JavaScript. A malicious or compromised server could ship altered code. The extension is the stronger option because its code is fixed at install time.
- Item metadata that the server needs for sync (ids, sizes, times) is not hidden.
- PBKDF2 is less memory-hard than Argon2; it was chosen because WebCrypto provides it natively. Raise iterations if your devices allow.
- Master-password strength is the dominant security factor; the server's online rate limiting does not help against an attacker who has the database.
