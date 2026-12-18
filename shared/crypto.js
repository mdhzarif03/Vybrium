// Vybrium cryptographic core (WebCrypto only; runs in browsers, extensions and Node >= 20).
// See docs/crypto-design.md for the full design and its limitations.
//
//   master password + email --PBKDF2-SHA256--> masterKey (256 bit)
//   masterKey --HKDF--> authHash   (sent to the server; server stores a scrypt hash of it)
//   masterKey --HKDF--> wrapKey    (never leaves the device; wraps the vault key)
//   vaultKey: random 256-bit AES-GCM key; encrypts every vault record. Server only ever sees
//             the vaultKey wrapped by wrapKey (and a second copy wrapped by the recovery key).

const te = new TextEncoder();
const td = new TextDecoder();
const subtle = globalThis.crypto.subtle;

export const KDF_DEFAULT_ITERATIONS = 600_000; // OWASP 2023 guidance for PBKDF2-HMAC-SHA256
export const FORMAT = 'v1';

// ---------- encoding helpers ----------
export function toB64(bytes) {
  let s = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) s += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  return btoa(s);
}
export function fromB64(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
export const utf8 = (s) => te.encode(s);
export const randomBytes = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));
export function randomId() {
  return globalThis.crypto.randomUUID();
}

// ---------- key derivation ----------
async function pbkdf2(password, salt, iterations) {
  const base = await subtle.importKey('raw', te.encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base, 256));
}
async function hkdf(ikm, info, length = 32) {
  const base = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: te.encode(info) },
    base,
    length * 8
  );
  return new Uint8Array(bits);
}

/** Derive the server-auth value and the local key-wrapping key from the master password. */
export async function deriveMasterKeys(password, email, iterations = KDF_DEFAULT_ITERATIONS) {
  if (!password) throw new Error('Master password is required');
  const salt = te.encode('vybrium:kdf:v1:' + email.trim().toLowerCase());
  const master = await pbkdf2(password, salt, iterations);
  const authBytes = await hkdf(master, 'vybrium:auth:v1');
  const wrapBytes = await hkdf(master, 'vybrium:wrap:v1');
  const wrapKey = await subtle.importKey('raw', wrapBytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
  master.fill(0);
  wrapBytes.fill(0);
  return { authHash: toB64(authBytes), wrapKey };
}

// ---------- AES-GCM primitives ----------
export async function aesEncrypt(key, plainBytes, aad) {
  const iv = randomBytes(12);
  const ct = new Uint8Array(
    await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode(aad), tagLength: 128 }, key, plainBytes)
  );
  return `${FORMAT}.${toB64(iv)}.${toB64(ct)}`;
}
export async function aesDecrypt(key, blob, aad) {
  const parts = String(blob).split('.');
  if (parts.length !== 3 || parts[0] !== FORMAT) throw new Error('Unsupported ciphertext format');
  const iv = fromB64(parts[1]);
  const ct = fromB64(parts[2]);
  return new Uint8Array(
    await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: te.encode(aad), tagLength: 128 }, key, ct)
  );
}

// ---------- vault key ----------
export const generateVaultKeyBytes = () => randomBytes(32);
export function importVaultKey(bytes) {
  return subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
}
const VK_AAD = 'vybrium:vault-key:v1';
export const wrapVaultKey = (wrapKey, vaultKeyBytes) => aesEncrypt(wrapKey, vaultKeyBytes, VK_AAD);
export const unwrapVaultKey = (wrapKey, blob) => aesDecrypt(wrapKey, blob, VK_AAD);

// ---------- vault records ----------
export async function encryptRecord(vaultKey, id, obj) {
  return aesEncrypt(vaultKey, te.encode(JSON.stringify(obj)), `vybrium:item:${id}`);
}
export async function decryptRecord(vaultKey, id, blob) {
  return JSON.parse(td.decode(await aesDecrypt(vaultKey, blob, `vybrium:item:${id}`)));
}

/** Encrypt arbitrary JSON under the vault key for a named purpose (local caches, exports). */
export async function encryptJSON(vaultKey, purpose, obj) {
  return aesEncrypt(vaultKey, te.encode(JSON.stringify(obj)), `vybrium:blob:${purpose}`);
}
export async function decryptJSON(vaultKey, purpose, blob) {
  return JSON.parse(td.decode(await aesDecrypt(vaultKey, blob, `vybrium:blob:${purpose}`)));
}

// ---------- recovery key ----------
const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/** Returns {bytes, display}. `display` is a 52-char Crockford base32 string in groups of four. */
export function generateRecoveryKey() {
  const bytes = randomBytes(32);
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += CROCKFORD[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += CROCKFORD[(value << (5 - bits)) & 31];
  return { bytes, display: out.match(/.{1,4}/g).join('-') };
}
export function parseRecoveryKey(text) {
  const clean = String(text).toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  if (clean.length !== 52) throw new Error('Recovery key must contain 52 characters');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = CROCKFORD.indexOf(ch);
    if (idx < 0) throw new Error('Recovery key contains an invalid character');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
    value &= 0xffff;
  }
  return new Uint8Array(out.slice(0, 32));
}
export async function deriveRecoveryKeys(recoveryBytes) {
  const wrapBytes = await hkdf(recoveryBytes, 'vybrium:recovery-wrap:v1');
  const authBytes = await hkdf(recoveryBytes, 'vybrium:recovery-auth:v1');
  const wrapKey = await subtle.importKey('raw', wrapBytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
  return { wrapKey, authHash: toB64(authBytes) };
}

// ---------- account bootstrap helpers ----------
/** Everything the server needs to create an account. The server never receives the password, vault key or recovery key. */
export async function createAccountMaterial(password, email, iterations = KDF_DEFAULT_ITERATIONS) {
  const { authHash, wrapKey } = await deriveMasterKeys(password, email, iterations);
  const vaultKeyBytes = generateVaultKeyBytes();
  const recovery = generateRecoveryKey();
  const rk = await deriveRecoveryKeys(recovery.bytes);
  return {
    body: {
      email,
      authHash,
      kdfIterations: iterations,
      protectedVaultKey: await wrapVaultKey(wrapKey, vaultKeyBytes),
      recoveryProtectedVaultKey: await wrapVaultKey(rk.wrapKey, vaultKeyBytes),
      recoveryAuthHash: rk.authHash,
    },
    vaultKeyBytes,
    recoveryKey: recovery.display,
  };
}

// ---------- misc ----------
export async function sha1HexUpper(text) {
  const d = new Uint8Array(await subtle.digest('SHA-1', te.encode(text)));
  return [...d].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}
export async function sha256Hex(text) {
  const d = new Uint8Array(await subtle.digest('SHA-256', typeof text === 'string' ? te.encode(text) : text));
  return [...d].map((b) => b.toString(16).padStart(2, '0')).join('');
}
