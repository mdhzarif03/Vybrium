import http from 'node:http';
import { loadConfig, VERSION } from './config.js';
import { openDb } from './db.js';
import { createMailer } from './mail.js';
import { createRateLimiter } from './ratelimit.js';
import { createHibp } from './hibp.js';
import { Router } from './router.js';
import { serveStatic } from './static.js';
import { HttpError, RAW, now, uuid, randomToken, sha256, jsonParse } from './util.js';
import { registerAuth } from './routes/auth.js';
import { registerAccount } from './routes/account.js';
import { registerVault } from './routes/vault.js';
import { registerSecurity } from './routes/security.js';
import { registerMisc } from './routes/misc.js';
import { startJobs } from './jobs.js';

export function createApp(overrides = {}) {
  const cfg = loadConfig(overrides);
  const log = overrides.log || console;
  const db = openDb(cfg.dbPath);
  const mailer = createMailer(cfg, log);
  const rl = createRateLimiter();
  const hibp = createHibp(cfg, cfg.fetchImpl || globalThis.fetch);
  const streams = new Map(); // userId -> Set<{res, sessionId}>

  const svc = {
    cfg, db, mailer, rl, hibp, log,
    logActivity(userId, type, { detail = {}, ip = null, deviceId = null } = {}) {
      db.prepare('INSERT INTO activity (user_id, ts, type, detail, ip, device_id) VALUES (?,?,?,?,?,?)').run(userId, now(), type, JSON.stringify(detail), ip, deviceId);
    },
    createAlert(userId, { severity = 'info', type, title, body = '', dedupeKey = null }) {
      try {
        db.prepare('INSERT INTO alerts (user_id, ts, severity, type, title, body, dedupe_key) VALUES (?,?,?,?,?,?,?)').run(userId, now(), severity, type, title, body, dedupeKey);
        return true;
      } catch (e) {
        if (/UNIQUE/.test(e.message)) return false;
        throw e;
      }
    },
    issueToken(userId, purpose, ttlMs, meta = {}) {
      const raw = randomToken(32);
      db.prepare('INSERT INTO tokens (token_hash, user_id, purpose, meta, expires_at) VALUES (?,?,?,?,?)').run(sha256(raw), userId, purpose, JSON.stringify(meta), now() + ttlMs);
      return raw;
    },
    peekToken(raw, purpose) {
      if (typeof raw !== 'string' || raw.length < 20 || raw.length > 128) return null;
      const row = db.prepare('SELECT * FROM tokens WHERE token_hash=? AND purpose=? AND used=0 AND expires_at>?').get(sha256(raw), purpose, now());
      return row ? { userId: row.user_id, meta: jsonParse(row.meta, {}), hash: row.token_hash } : null;
    },
    /** Atomically mark a token as used. Returns false if it was already used or expired. */
    consumeToken(hash) {
      return db.prepare('UPDATE tokens SET used=1 WHERE token_hash=? AND used=0 AND expires_at>?').run(hash, now()).changes === 1;
    },
    revokeSessions(userId, exceptSessionId = null) {
      db.prepare('UPDATE sessions SET revoked=1 WHERE user_id=? AND revoked=0 AND id != ?').run(userId, exceptSessionId || '');
      for (const s of streams.get(userId) || []) if (s.sessionId !== exceptSessionId) { try { s.res.end(); } catch { /* closed */ } }
    },
    publish(userId, event, data, exceptSessionId) {
      for (const s of streams.get(userId) || []) {
        if (s.sessionId === exceptSessionId) continue;
        try { s.res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`); } catch { /* closed */ }
      }
    },
    addStream(userId, entry) {
      if (!streams.has(userId)) streams.set(userId, new Set());
      streams.get(userId).add(entry);
      return () => { streams.get(userId)?.delete(entry); };
    },
    snapshotBackup(userId, kind) {
      const rows = db.prepare('SELECT id, kind, blob, revision FROM vault_items WHERE user_id=? AND deleted=0').all(userId);
      const epoch = db.prepare('SELECT vault_epoch FROM users WHERE id=?').get(userId).vault_epoch;
      const data = JSON.stringify({ format: 'vybrium-server-snapshot-v1', epoch, items: rows.map((r) => ({ ...r })) });
      const id = uuid();
      db.prepare('INSERT INTO backups (id, user_id, kind, created_at, item_count, size, data) VALUES (?,?,?,?,?,?,?)').run(id, userId, kind, now(), rows.length, data.length, data);
      const old = db.prepare('SELECT id FROM backups WHERE user_id=? AND kind=? ORDER BY created_at DESC, rowid DESC LIMIT -1 OFFSET ?').all(userId, kind, cfg.backupsKeep);
      for (const o of old) db.prepare('DELETE FROM backups WHERE id=?').run(o.id);
      if (kind === 'auto') db.prepare('UPDATE users SET last_auto_backup=? WHERE id=?').run(now(), userId);
      return id;
    },
  };

  const router = new Router();
  registerAuth(router, svc);
  registerAccount(router, svc);
  registerVault(router, svc);
  registerSecurity(router, svc);
  registerMisc(router, svc);

  function clientIp(req) {
    if (cfg.trustProxy) {
      const xf = req.headers['x-forwarded-for'];
      if (xf) return String(xf).split(',')[0].trim();
    }
    return req.socket.remoteAddress || '';
  }

  function securityHeaders(res) {
    res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' https://api.pwnedpasswords.com; media-src 'self' blob:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(self), microphone=(), geolocation=(), payment=()');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    if (cfg.publicUrl.startsWith('https://')) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }

  function cors(req, res) {
    const origin = req.headers.origin;
    if (!origin) return;
    const ok = cfg.corsOrigins.includes('*') || cfg.corsOrigins.includes(origin) || origin === cfg.publicUrl ||
      /^(chrome-extension|moz-extension|safari-web-extension):\/\//.test(origin) || /^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);
    if (!ok) return;
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
    res.setHeader('Access-Control-Max-Age', '600');
  }

  async function readBody(req) {
    const chunks = [];
    let size = 0;
    for await (const c of req) {
      size += c.length;
      if (size > cfg.maxBodyBytes) throw new HttpError(413, 'payload_too_large', 'Request body too large');
      chunks.push(c);
    }
    if (!size) return undefined;
    if (!/^application\/json/i.test(req.headers['content-type'] || '')) throw new HttpError(415, 'unsupported_media_type', 'Use application/json');
    let parsed;
    try { parsed = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { throw new HttpError(400, 'invalid_json', 'Body is not valid JSON'); }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) throw new HttpError(400, 'invalid_json', 'Body must be a JSON object');
    return parsed;
  }

  function authenticate(req) {
    const h = req.headers.authorization || '';
    const m = /^Bearer ([A-Za-z0-9_-]{20,128})$/.exec(h);
    if (!m) throw new HttpError(401, 'unauthorized', 'Sign in required');
    const s = db.prepare('SELECT * FROM sessions WHERE token_hash=?').get(sha256(m[1]));
    if (!s || s.revoked || s.expires_at < now()) throw new HttpError(401, 'unauthorized', 'Session expired or revoked');
    const user = db.prepare('SELECT * FROM users WHERE id=?').get(s.user_id);
    if (!user) throw new HttpError(401, 'unauthorized', 'Account not found');
    const device = db.prepare('SELECT * FROM devices WHERE user_id=? AND id=?').get(s.user_id, s.device_id);
    if (!device || !device.approved) throw new HttpError(401, 'unauthorized', 'Device not authorised');
    return { user, session: s, device };
  }

  function touchSession(ctx) {
    const t = now();
    if (t - ctx.session.last_seen < 60_000) return;
    const prefs = jsonParse(ctx.user.prefs, {});
    const days = ctx.device.trusted ? cfg.trustedSessionDays : Math.min(30, Math.max(1, prefs.sessionLifetimeDays || cfg.sessionDays));
    db.prepare('UPDATE sessions SET last_seen=?, expires_at=?, ip=? WHERE id=?').run(t, t + days * 86_400_000, ctx.ip, ctx.session.id);
    db.prepare('UPDATE devices SET last_seen=?, last_ip=? WHERE user_id=? AND id=?').run(t, ctx.ip, ctx.user.id, ctx.device.id);
  }

  function send(res, status, body, headers = {}) {
    const payload = body === undefined ? '' : JSON.stringify(body);
    res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
    res.end(payload);
  }

  async function handleApi(req, res, url, ip) {
    cors(req, res);
    if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
    rl.hit(`api:${ip}`, cfg.rateLimit.api);
    const { route, params, pathMatched } = router.match(req.method, url.pathname);
    if (!route) throw new HttpError(pathMatched ? 405 : 404, pathMatched ? 'method_not_allowed' : 'not_found', pathMatched ? 'Method not allowed' : 'Unknown endpoint');
    const ctx = { req, res, url, params, ip, userAgent: String(req.headers['user-agent'] || '').slice(0, 300), query: Object.fromEntries(url.searchParams), status: 200, headers: {} };
    if (route.opts.auth) {
      Object.assign(ctx, authenticate(req));
      touchSession(ctx);
    }
    if (['POST', 'PATCH', 'PUT'].includes(req.method)) ctx.body = (await readBody(req)) || {};
    const out = await route.handler(ctx);
    if (out === RAW) return;
    if (out === undefined) { res.writeHead(204, { 'Cache-Control': 'no-store' }); return res.end(); }
    send(res, ctx.status, out, ctx.headers);
  }

  const server = http.createServer(async (req, res) => {
    const ip = clientIp(req);
    securityHeaders(res);
    try {
      const url = new URL(req.url, 'http://localhost');
      if (url.pathname.startsWith('/api/')) await handleApi(req, res, url, ip);
      else serveStatic(cfg, req, res, url.pathname);
    } catch (e) {
      if (res.headersSent) { try { res.end(); } catch { /* ignore */ } return; }
      if (e instanceof HttpError) {
        const headers = e.status === 429 && e.extra?.retryAfter ? { 'Retry-After': String(e.extra.retryAfter) } : {};
        cors(req, res);
        return send(res, e.status, { error: { code: e.code, message: e.message, extra: e.extra } }, headers);
      }
      log.error('[server] unhandled error:', e);
      send(res, 500, { error: { code: 'internal_error', message: 'Something went wrong' } });
    }
  });
  server.requestTimeout = 60_000;
  server.headersTimeout = 20_000;

  const jobs = cfg.runJobs ? startJobs(svc) : { stop() {} };

  return {
    cfg, db, svc, server, version: VERSION,
    listen() {
      return new Promise((resolve) => server.listen(cfg.port, cfg.host, () => resolve(server.address())));
    },
    close() {
      jobs.stop();
      rl.stop();
      for (const set of streams.values()) for (const s of set) { try { s.res.end(); } catch { /* closed */ } }
      server.closeAllConnections?.();
      return new Promise((resolve) => server.close(() => { try { db.close(); } catch { /* already closed */ } resolve(); }));
    },
  };
}
