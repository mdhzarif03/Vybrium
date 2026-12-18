// RFC 6238 TOTP / RFC 4226 HOTP using WebCrypto. Works offline.
const subtle = globalThis.crypto.subtle;
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Decode(input) {
  const clean = String(input).toUpperCase().replace(/[\s=-]/g, '');
  if (!clean) throw new Error('Empty secret');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = B32.indexOf(ch);
    if (idx < 0) throw new Error('Secret is not valid base32');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
    value &= 0xfff;
  }
  return new Uint8Array(out);
}
export function base32Encode(bytes) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

const HASHES = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };

export async function hotp(secretBytes, counter, { digits = 6, algorithm = 'SHA1' } = {}) {
  const hash = HASHES[String(algorithm).toUpperCase().replace('-', '')];
  if (!hash) throw new Error('Unsupported algorithm ' + algorithm);
  const key = await subtle.importKey('raw', secretBytes, { name: 'HMAC', hash }, false, ['sign']);
  const msg = new ArrayBuffer(8);
  const view = new DataView(msg);
  view.setUint32(0, Math.floor(counter / 2 ** 32));
  view.setUint32(4, counter >>> 0);
  const mac = new Uint8Array(await subtle.sign('HMAC', key, msg));
  const off = mac[mac.length - 1] & 0x0f;
  const bin =
    ((mac[off] & 0x7f) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3];
  return String(bin % 10 ** digits).padStart(digits, '0');
}

/** entry: {secret (base32), period=30, digits=6, algorithm='SHA1'} */
export async function generateTOTP(entry, timeMs = Date.now()) {
  const period = entry.period || 30;
  const counter = Math.floor(timeMs / 1000 / period);
  return hotp(base32Decode(entry.secret), counter, { digits: entry.digits || 6, algorithm: entry.algorithm || 'SHA1' });
}
export function secondsRemaining(entry, timeMs = Date.now()) {
  const period = entry.period || 30;
  return period - (Math.floor(timeMs / 1000) % period);
}

/** Parse otpauth://totp/Issuer:account?secret=...&issuer=... */
export function parseOtpauth(uri) {
  let url;
  try {
    url = new URL(String(uri).trim());
  } catch {
    throw new Error('Not a valid otpauth URI');
  }
  if (url.protocol !== 'otpauth:') throw new Error('Not an otpauth URI');
  if (url.hostname !== 'totp') throw new Error('Only time-based (totp) codes are supported');
  const label = decodeURIComponent(url.pathname.replace(/^\//, ''));
  const [labelIssuer, ...rest] = label.includes(':') ? label.split(':') : ['', label];
  const p = url.searchParams;
  const secret = (p.get('secret') || '').replace(/\s/g, '').toUpperCase();
  base32Decode(secret); // validate
  const algorithm = (p.get('algorithm') || 'SHA1').toUpperCase();
  if (!HASHES[algorithm]) throw new Error('Unsupported algorithm ' + algorithm);
  const digits = parseInt(p.get('digits') || '6', 10);
  const period = parseInt(p.get('period') || '30', 10);
  if (![6, 7, 8].includes(digits)) throw new Error('Unsupported digit count');
  if (!(period >= 5 && period <= 300)) throw new Error('Unsupported period');
  return {
    issuer: p.get('issuer') || labelIssuer.trim(),
    account: rest.join(':').trim() || (labelIssuer ? '' : label),
    secret,
    algorithm,
    digits,
    period,
  };
}
export function buildOtpauth(e) {
  const label = encodeURIComponent((e.issuer ? e.issuer + ':' : '') + (e.account || ''));
  const q = new URLSearchParams({ secret: e.secret, algorithm: e.algorithm || 'SHA1', digits: String(e.digits || 6), period: String(e.period || 30) });
  if (e.issuer) q.set('issuer', e.issuer);
  return `otpauth://totp/${label}?${q}`;
}
