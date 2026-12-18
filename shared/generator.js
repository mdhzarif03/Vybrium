// Password and passphrase generation using the platform CSPRNG with rejection sampling (no modulo bias).
import { WORDLIST } from './wordlist.js';

const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const DIGITS = '0123456789';
const SYMBOLS = '!@#$%^&*()-_=+[]{};:,.<>?/~';
const AMBIGUOUS = new Set('Il1O0o|`\'";:,.'.split(''));

/** Uniform random integer in [0, max) */
export function randomInt(max) {
  if (!Number.isInteger(max) || max <= 0 || max > 2 ** 32) throw new RangeError('max out of range');
  const limit = Math.floor(2 ** 32 / max) * max;
  const buf = new Uint32Array(1);
  do {
    globalThis.crypto.getRandomValues(buf);
  } while (buf[0] >= limit);
  return buf[0] % max;
}
function shuffle(arr) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

export const DEFAULT_PASSWORD_OPTIONS = {
  length: 20, uppercase: true, lowercase: true, numbers: true, symbols: true, excludeAmbiguous: false,
};

export function generatePassword(opts = {}) {
  const o = { ...DEFAULT_PASSWORD_OPTIONS, ...opts };
  const length = Math.max(4, Math.min(256, Math.floor(o.length)));
  const filt = (s) => (o.excludeAmbiguous ? [...s].filter((c) => !AMBIGUOUS.has(c)).join('') : s);
  const sets = [];
  if (o.lowercase) sets.push(filt(LOWER));
  if (o.uppercase) sets.push(filt(UPPER));
  if (o.numbers) sets.push(filt(DIGITS));
  if (o.symbols) sets.push(filt(o.symbolSet || SYMBOLS));
  if (!sets.length) throw new Error('Select at least one character type');
  if (length < sets.length) throw new Error('Length too short for the selected character types');
  const pool = sets.join('');
  const chars = sets.map((s) => s[randomInt(s.length)]); // guarantee one of each selected type
  while (chars.length < length) chars.push(pool[randomInt(pool.length)]);
  return shuffle(chars).join('');
}
export function passwordEntropyBits(opts = {}) {
  const o = { ...DEFAULT_PASSWORD_OPTIONS, ...opts };
  const filt = (s) => (o.excludeAmbiguous ? [...s].filter((c) => !AMBIGUOUS.has(c)).join('') : s);
  let n = 0;
  if (o.lowercase) n += filt(LOWER).length;
  if (o.uppercase) n += filt(UPPER).length;
  if (o.numbers) n += filt(DIGITS).length;
  if (o.symbols) n += filt(SYMBOLS).length;
  return n ? Math.floor(o.length * Math.log2(n)) : 0;
}

export function generatePassphrase({ words = 5, separator = '-', capitalize = false, includeNumber = false } = {}) {
  const n = Math.max(3, Math.min(12, Math.floor(words)));
  const out = [];
  for (let i = 0; i < n; i++) {
    let w = WORDLIST[randomInt(WORDLIST.length)];
    if (capitalize) w = w[0].toUpperCase() + w.slice(1);
    out.push(w);
  }
  if (includeNumber) {
    const idx = randomInt(out.length);
    out[idx] += String(randomInt(10));
  }
  return out.join(separator);
}
export const passphraseEntropyBits = (words = 5) => Math.floor(words * Math.log2(WORDLIST.length));
