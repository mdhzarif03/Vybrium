import { HttpError, now, str, int, b64Hash, wrapped, jsonParse, bad, verifySecret, hashSecret } from '../util.js';
import { templates } from '../mail.js';
import { publicUser } from './auth.js';

const PREFS = {
  theme: (v) => ['system', 'light', 'dark'].includes(v),
  language: (v) => typeof v === 'string' && /^[a-z]{2,3}(-[A-Za-z]{2,4})?$/.test(v),
  loginNotifications: (v) => typeof v === 'boolean',
  securityEmails: (v) => typeof v === 'boolean',
  requireDeviceApproval: (v) => typeof v === 'boolean',
  breachMonitoring: (v) => typeof v === 'boolean',
  sessionLifetimeDays: (v) => Number.isInteger(v) && v >= 1 && v <= 30,
};

export function registerAccount(r, svc) {
  const { db, cfg, mailer, rl } = svc;

  const verifyAuth = async (user, authHash, ctx) => {
    rl.hit(`reauth:${user.id}`, 10);
    if (!(await verifySecret(b64Hash(authHash, 'authHash'), user.auth_hash))) {
      svc.logActivity(user.id, 'reauth_failed', { ip: ctx.ip });
      throw new HttpError(401, 'invalid_credentials', 'Incorrect master password');
    }
  };

  r.add('GET', '/api/account', { auth: true }, (ctx) => {
    const u = ctx.user;
    const items = db.prepare('SELECT COUNT(*) c FROM vault_items WHERE user_id=? AND deleted=0').get(u.id).c;
    return {
      user: publicUser(u), kdfIterations: u.kdf_iterations, protectedVaultKey: u.protected_vault_key, vaultEpoch: u.vault_epoch,
      stats: { items, sessions: db.prepare('SELECT COUNT(*) c FROM sessions WHERE user_id=? AND revoked=0 AND expires_at>?').get(u.id, now()).c, devices: db.prepare('SELECT COUNT(*) c FROM devices WHERE user_id=?').get(u.id).c, unreadAlerts: db.prepare('SELECT COUNT(*) c FROM alerts WHERE user_id=? AND read=0').get(u.id).c },
    };
  });

  r.add('PATCH', '/api/account', { auth: true }, (ctx) => {
    const b = ctx.body;
    const u = ctx.user;
    let name = u.display_name;
    if (b.displayName !== undefined) name = str(b.displayName, 'displayName', { max: 80 }).trim();
    const prefs = jsonParse(u.prefs, {});
    if (b.prefs !== undefined) {
      if (typeof b.prefs !== 'object' || !b.prefs) throw bad('invalid_request', 'prefs is invalid');
      for (const [k, v] of Object.entries(b.prefs)) {
        if (!PREFS[k]) throw bad('invalid_request', `Unknown preference ${k}`);
        if (!PREFS[k](v)) throw bad('invalid_request', `Invalid value for ${k}`);
        prefs[k] = v;
      }
    }
    db.prepare('UPDATE users SET display_name=?, prefs=?, updated_at=? WHERE id=?').run(name, JSON.stringify(prefs), now(), u.id);
    svc.logActivity(u.id, 'profile_updated', { ip: ctx.ip, deviceId: ctx.device.id, detail: { prefs: b.prefs ? Object.keys(b.prefs) : [], displayName: b.displayName !== undefined } });
    return { user: publicUser(db.prepare('SELECT * FROM users WHERE id=?').get(u.id)) };
  });

  r.add('POST', '/api/account/change-password', { auth: true }, async (ctx) => {
    const b = ctx.body;
    await verifyAuth(ctx.user, b.currentAuthHash, ctx);
    const newAuth = b64Hash(b.newAuthHash, 'newAuthHash');
    const it = int(b.newKdfIterations, 'newKdfIterations', { min: cfg.minKdfIterations, max: 5_000_000 });
    const pvk = wrapped(b.newProtectedVaultKey, 'newProtectedVaultKey');
    const stored = await hashSecret(newAuth);
    db.tx(() => {
      db.prepare('UPDATE users SET auth_hash=?, kdf_iterations=?, protected_vault_key=?, updated_at=? WHERE id=?').run(stored, it, pvk, now(), ctx.user.id);
      svc.revokeSessions(ctx.user.id, ctx.session.id);
    });
    svc.logActivity(ctx.user.id, 'password_changed', { ip: ctx.ip, deviceId: ctx.device.id });
    svc.createAlert(ctx.user.id, { severity: 'medium', type: 'password_changed', title: 'Master password changed', body: 'All other sessions were signed out.' });
    await mailer.send({ to: ctx.user.email, ...templates.passwordChanged() });
    return { ok: true };
  });

  r.add('POST', '/api/account/recovery-key', { auth: true }, async (ctx) => {
    const b = ctx.body;
    await verifyAuth(ctx.user, b.authHash, ctx);
    const rpvk = wrapped(b.recoveryProtectedVaultKey, 'recoveryProtectedVaultKey');
    const rah = await hashSecret(b64Hash(b.recoveryAuthHash, 'recoveryAuthHash'));
    db.prepare('UPDATE users SET recovery_protected_key=?, recovery_auth_hash=?, updated_at=? WHERE id=?').run(rpvk, rah, now(), ctx.user.id);
    svc.logActivity(ctx.user.id, 'recovery_key_rotated', { ip: ctx.ip, deviceId: ctx.device.id });
    return { ok: true };
  });

  r.add('POST', '/api/account/delete', { auth: true }, async (ctx) => {
    await verifyAuth(ctx.user, ctx.body.authHash, ctx);
    svc.revokeSessions(ctx.user.id);
    db.prepare('DELETE FROM users WHERE id=?').run(ctx.user.id); // cascades to every table
    svc.log.log?.('[account] deleted account', ctx.user.id);
  });

  // ----- sessions -----
  r.add('GET', '/api/sessions', { auth: true }, (ctx) => {
    const rows = db.prepare(`SELECT s.id, s.device_id, s.created_at, s.last_seen, s.expires_at, s.ip, s.user_agent, d.name device_name, d.type device_type
      FROM sessions s LEFT JOIN devices d ON d.user_id=s.user_id AND d.id=s.device_id
      WHERE s.user_id=? AND s.revoked=0 AND s.expires_at>? ORDER BY s.last_seen DESC`).all(ctx.user.id, now());
    return { sessions: rows.map((s) => ({ id: s.id, deviceId: s.device_id, deviceName: s.device_name, deviceType: s.device_type, createdAt: s.created_at, lastSeen: s.last_seen, expiresAt: s.expires_at, ip: s.ip, userAgent: s.user_agent, current: s.id === ctx.session.id })) };
  });

  r.add('DELETE', '/api/sessions/:id', { auth: true }, (ctx) => {
    const res = db.prepare('UPDATE sessions SET revoked=1 WHERE id=? AND user_id=?').run(ctx.params.id, ctx.user.id);
    if (!res.changes) throw new HttpError(404, 'not_found', 'Session not found');
    svc.logActivity(ctx.user.id, 'session_revoked', { ip: ctx.ip, deviceId: ctx.device.id, detail: { sessionId: ctx.params.id } });
  });

  // ----- devices -----
  r.add('GET', '/api/devices', { auth: true }, (ctx) => {
    const rows = db.prepare(`SELECT d.*, (SELECT COUNT(*) FROM sessions s WHERE s.user_id=d.user_id AND s.device_id=d.id AND s.revoked=0 AND s.expires_at>?) active_sessions
      FROM devices d WHERE d.user_id=? ORDER BY d.last_seen DESC`).all(now(), ctx.user.id);
    return { devices: rows.map((d) => ({ id: d.id, name: d.name, type: d.type, trusted: !!d.trusted, approved: !!d.approved, firstSeen: d.first_seen, lastSeen: d.last_seen, lastIp: d.last_ip, userAgent: d.user_agent, activeSessions: d.active_sessions, current: d.id === ctx.device.id })) };
  });

  r.add('PATCH', '/api/devices/:id', { auth: true }, (ctx) => {
    const d = db.prepare('SELECT * FROM devices WHERE user_id=? AND id=?').get(ctx.user.id, ctx.params.id);
    if (!d) throw new HttpError(404, 'not_found', 'Device not found');
    const trusted = ctx.body.trusted === undefined ? d.trusted : ctx.body.trusted ? 1 : 0;
    const name = ctx.body.name === undefined ? d.name : str(ctx.body.name, 'name', { min: 1, max: 80 }).trim();
    db.prepare('UPDATE devices SET trusted=?, name=? WHERE user_id=? AND id=?').run(trusted, name, ctx.user.id, d.id);
    svc.logActivity(ctx.user.id, trusted !== d.trusted ? (trusted ? 'device_trusted' : 'device_untrusted') : 'device_renamed', { ip: ctx.ip, deviceId: ctx.device.id, detail: { target: d.id, name } });
    return { ok: true };
  });

  r.add('POST', '/api/devices/:id/approve', { auth: true }, (ctx) => {
    const res = db.prepare('UPDATE devices SET approved=1 WHERE user_id=? AND id=?').run(ctx.user.id, ctx.params.id);
    if (!res.changes) throw new HttpError(404, 'not_found', 'Device not found');
    svc.logActivity(ctx.user.id, 'device_approved', { ip: ctx.ip, deviceId: ctx.device.id, detail: { target: ctx.params.id, via: 'session' } });
    return { ok: true };
  });

  r.add('DELETE', '/api/devices/:id', { auth: true }, (ctx) => {
    const d = db.prepare('SELECT * FROM devices WHERE user_id=? AND id=?').get(ctx.user.id, ctx.params.id);
    if (!d) throw new HttpError(404, 'not_found', 'Device not found');
    db.tx(() => {
      db.prepare('UPDATE sessions SET revoked=1 WHERE user_id=? AND device_id=?').run(ctx.user.id, d.id);
      db.prepare('DELETE FROM devices WHERE user_id=? AND id=?').run(ctx.user.id, d.id);
    });
    svc.logActivity(ctx.user.id, 'device_removed', { ip: ctx.ip, deviceId: ctx.device.id, detail: { target: d.id, name: d.name } });
  });

  // ----- activity & alerts -----
  r.add('GET', '/api/activity', { auth: true }, (ctx) => {
    const limit = Math.min(200, Math.max(1, parseInt(ctx.query.limit || '50', 10) || 50));
    const before = parseInt(ctx.query.before || '0', 10) || Number.MAX_SAFE_INTEGER;
    const rows = db.prepare('SELECT id, ts, type, detail, ip, device_id FROM activity WHERE user_id=? AND id<? ORDER BY id DESC LIMIT ?').all(ctx.user.id, before, limit);
    return { events: rows.map((e) => ({ id: e.id, ts: e.ts, type: e.type, detail: jsonParse(e.detail, {}), ip: e.ip, deviceId: e.device_id })) };
  });

  r.add('GET', '/api/alerts', { auth: true }, (ctx) => {
    const rows = db.prepare('SELECT id, ts, severity, type, title, body, read FROM alerts WHERE user_id=? ORDER BY id DESC LIMIT 200').all(ctx.user.id);
    return { alerts: rows.map((a) => ({ ...a, read: !!a.read })) };
  });
  r.add('POST', '/api/alerts/read-all', { auth: true }, (ctx) => {
    db.prepare('UPDATE alerts SET read=1 WHERE user_id=?').run(ctx.user.id);
  });
  r.add('POST', '/api/alerts/:id/read', { auth: true }, (ctx) => {
    db.prepare('UPDATE alerts SET read=1 WHERE user_id=? AND id=?').run(ctx.user.id, Number(ctx.params.id) || 0);
  });
}
