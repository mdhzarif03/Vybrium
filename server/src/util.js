import crypto from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(crypto.scrypt);

export class HttpError extends Error {
  constructor(status, code, message, extra) {
    super(message || code);
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}
export const bad = (code, message, extra) => new HttpError(400, code, message, extra);
export const RAW = Symbol('raw'); // handler wrote the response itself (SSE)

export const now = () => Date.now();
export const uuid = () => crypto.randomUUID();
export const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');
export const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

// The client sends a 256-bit value derived from the master password (never the password itself).
// We still hash it with scrypt so a database leak does not directly yield login credentials.
const SCRYPT = { N: 2 ** 15, r: 8, p: 1, maxmem: 128 * 1024 * 1024 };
export async function hashSecret(secret) {
  const salt = crypto.randomBytes(16);
  const hash = await scrypt(secret, salt, 32, SCRYPT);
  return `s1$${salt.toString('base64')}$${hash.toString('base64')}`;
}
export async function verifySecret(secret, stored) {
  const [v, saltB64, hashB64] = String(stored || '').split('$');
  if (v !== 's1' || !saltB64 || !hashB64) return false;
  const expected = Buffer.from(hashB64, 'base64');
  const actual = await scrypt(secret, Buffer.from(saltB64, 'base64'), expected.length, SCRYPT);
  return crypto.timingSafeEqual(expected, actual);
}
let dummy;
/** Burn comparable time when the account does not exist, to blunt user-enumeration by timing. */
export async function dummyVerify(secret) {
  dummy ||= await hashSecret('vybrium-dummy');
  await verifySecret(secret, dummy);
}

// ----- validation -----
export const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,255}\.[^\s@]{2,}$/;
export function str(v, name, { min = 0, max = 1024, optional = false } = {}) {
  if (v === undefined || v === null) {
    if (optional) return undefined;
    throw bad('invalid_request', `${name} is required`);
  }
  if (typeof v !== 'string' || v.length < min || v.length > max) throw bad('invalid_request', `${name} is invalid`);
  return v;
}
export function email(v) {
  const s = str(v, 'email', { min: 3, max: 320 }).trim().toLowerCase();
  if (!EMAIL_RE.test(s)) throw bad('invalid_email', 'Enter a valid email address');
  return s;
}
export const b64Hash = (v, name) => {
  const s = str(v, name, { min: 40, max: 48 });
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(s)) throw bad('invalid_request', `${name} is invalid`);
  return s;
};
export const wrapped = (v, name) => {
  const s = str(v, name, { min: 20, max: 512 });
  if (!/^v1\.[A-Za-z0-9+/=]+\.[A-Za-z0-9+/=]+$/.test(s)) throw bad('invalid_request', `${name} is invalid`);
  return s;
};
export function int(v, name, { min = 0, max = Number.MAX_SAFE_INTEGER, optional = false } = {}) {
  if (v === undefined || v === null) {
    if (optional) return undefined;
    throw bad('invalid_request', `${name} is required`);
  }
  if (!Number.isInteger(v) || v < min || v > max) throw bad('invalid_request', `${name} is invalid`);
  return v;
}
export const jsonParse = (s, fallback) => { try { return JSON.parse(s); } catch { return fallback; } };
