import { HttpError, now, uuid, randomToken, sha256, hashSecret, verifySecret, dummyVerify, email as vEmail, str, int, b64Hash, wrapped, jsonParse, bad } from '../util.js';
import { templates } from '../mail.js';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const DEVICE_TYPES = ['web', 'chrome', 'firefox', 'edge', 'other'];

export const publicUser = (u) => ({
  id: u.id, email: u.email, displayName: u.display_name, emailVerified: !!u.email_verified,
  prefs: jsonParse(u.prefs, {}), createdAt: u.created_at,
});

function parseDevice(d) {
  if (!d || typeof d !== 'object') throw bad('invalid_request', 'device is required');
  const id = str(d.id, 'device.id', { min: 8, max: 64 });
  if (!/^[A-Za-z0-9-]+$/.test(id)) throw bad('invalid_request', 'device.id is invalid');
  const name = str(d.name, 'device.name', { min: 1, max: 80 }).trim() || 'Unknown device';
  const type = DEVICE_TYPES.includes(d.type) ? d.type : 'other';
  return { id, name, type };
}

export function registerAuth(r, svc) {
  const { db, cfg, mailer, rl, hibp } = svc;

  r.add('GET', '/api/health', {}, () => ({ ok: true }));

  r.add('GET', '/api/config', {}, () => ({
    name: 'Vybrium',
    registrationOpen: cfg.registrationOpen,
    requireEmailVerification: cfg.requireEmailVerification,
    defaultKdfIterations: cfg.defaultKdfIterations,
    minKdfIterations: cfg.minKdfIterations,
    mailTransport: cfg.mailTransport,
    breachMonitoringAvailable: hibp.configured,
  }));

  r.add('POST', '/api/auth/register', {}, async (ctx) => {
    if (!cfg.registrationOpen) throw new HttpError(403, 'registration_closed', 'Registration is disabled on this server');
    rl.hit(`register:${ctx.ip}`, cfg.rateLimit.auth);
    const b = ctx.body;
    const em = vEmail(b.email);
    const authHash = b64Hash(b.authHash, 'authHash');
    const iterations = int(b.kdfIterations, 'kdfIterations', { min: cfg.minKdfIterations, max: 5_000_000 });
    const pvk = wrapped(b.protectedVaultKey, 'protectedVaultKey');
    const rpvk = wrapped(b.recoveryProtectedVaultKey, 'recoveryProtectedVaultKey');
    const rah = b64Hash(b.recoveryAuthHash, 'recoveryAuthHash');
    const displayName = (str(b.displayName, 'displayName', { max: 80, optional: true }) || '').trim();
    if (db.prepare('SELECT 1 FROM users WHERE email=?').get(em)) throw new HttpError(409, 'email_taken', 'An account with this email already exists');
    const id = uuid();
    const [authStored, recStored] = [await hashSecret(authHash), await hashSecret(rah)];
    const t = now();
    try {
      db.prepare(`INSERT INTO users (id,email,display_name,auth_hash,kdf_iterations,protected_vault_key,recovery_protected_key,recovery_auth_hash,created_at,updated_at)
                  VALUES (?,?,?,?,?,?,?,?,?,?)`).run(id, em, displayName, authStored, iterations, pvk, rpvk, recStored, t, t);
    } catch (e) {
      if (/UNIQUE/.test(e.message)) throw new HttpError(409, 'email_taken', 'An account with this email already exists');
      throw e;
    }
    svc.logActivity(id, 'account_created', { ip: ctx.ip });
    const token = svc.issueToken(id, 'verify', DAY);
    await mailer.send({ to: em, ...templates.verify(`${cfg.publicUrl}/#/verify?token=${token}`) });
    ctx.status = 201;
    return { ok: true, verificationRequired: cfg.requireEmailVerification };
  });

  r.add('GET', '/api/auth/prelogin', {}, (ctx) => {
    rl.hit(`prelogin:${ctx.ip}`, cfg.rateLimit.auth * 6);
    const em = vEmail(ctx.query.email);
    const u = db.prepare('SELECT kdf_iterations FROM users WHERE email=?').get(em);
    return { kdfIterations: u ? u.kdf_iterations : cfg.defaultKdfIterations };
  });

  r.add('POST', '/api/auth/verify-email', {}, (ctx) => {
    rl.hit(`verify:${ctx.ip}`, cfg.rateLimit.auth);
    const tok = svc.peekToken(ctx.body.token, 'verify');
    if (!tok || !svc.consumeToken(tok.hash)) throw new HttpError(400, 'invalid_token', 'This verification link is invalid or has expired');
    db.prepare('UPDATE users SET email_verified=1, updated_at=? WHERE id=?').run(now(), tok.userId);
    svc.logActivity(tok.userId, 'email_verified', { ip: ctx.ip });
    return { ok: true };
  });

  r.add('POST', '/api/auth/resend-verification', {}, async (ctx) => {
    const em = vEmail(ctx.body.email);
    rl.hit(`resend:${ctx.ip}`, 5, HOUR);
    rl.hit(`resend:${em}`, 3, HOUR);
    const u = db.prepare('SELECT id, email_verified FROM users WHERE email=?').get(em);
    if (u && !u.email_verified) {
      const token = svc.issueToken(u.id, 'verify', DAY);
      await mailer.send({ to: em, ...templates.verify(`${cfg.publicUrl}/#/verify?token=${token}`) });
    }
    return { ok: true }; // identical response whether or not the account exists
  });

  r.add('POST', '/api/auth/login', {}, async (ctx) => {
    const b = ctx.body;
    const em = vEmail(b.email);
    const authHash = b64Hash(b.authHash, 'authHash');
    const dev = parseDevice(b.device);
    rl.hit(`login-ip:${ctx.ip}`, cfg.rateLimit.auth * 3);
    rl.hit(`login:${em}`, cfg.rateLimit.auth);
    const fail = () => new HttpError(401, 'invalid_credentials', 'Incorrect email or master password');

    const user = db.prepare('SELECT * FROM users WHERE email=?').get(em);
    if (!user) { await dummyVerify(authHash); throw fail(); }
    if (user.locked_until > now()) {
      await dummyVerify(authHash);
      throw new HttpError(429, 'account_locked', 'Too many failed attempts. Try again later.', { retryAfter: Math.ceil((user.locked_until - now()) / 1000) });
    }
    if (!(await verifySecret(authHash, user.auth_hash))) {
      const failed = user.failed_logins + 1;
      if (failed >= cfg.lockoutThreshold) {
        db.prepare('UPDATE users SET failed_logins=0, locked_until=? WHERE id=?').run(now() + cfg.lockoutMinutes * 60_000, user.id);
        svc.createAlert(user.id, { severity: 'high', type: 'account_locked', title: 'Account temporarily locked', body: `Too many failed sign-in attempts from ${ctx.ip || 'an unknown address'}.` });
      } else db.prepare('UPDATE users SET failed_logins=? WHERE id=?').run(failed, user.id);
      svc.logActivity(user.id, 'login_failed', { ip: ctx.ip, deviceId: dev.id, detail: { device: dev.name } });
      throw fail();
    }
    db.prepare('UPDATE users SET failed_logins=0, locked_until=0 WHERE id=?').run(user.id);
    if (cfg.requireEmailVerification && !user.email_verified) throw new HttpError(403, 'email_unverified', 'Verify your email address before signing in');

    const prefs = jsonParse(user.prefs, {});
    const t = now();
    let device = db.prepare('SELECT * FROM devices WHERE user_id=? AND id=?').get(user.id, dev.id);
    const isNew = !device;
    const hasOtherDevices = db.prepare('SELECT COUNT(*) c FROM devices WHERE user_id=? AND approved=1').get(user.id).c > 0;
    if (isNew) {
      const approved = prefs.requireDeviceApproval && hasOtherDevices ? 0 : 1;
      db.prepare('INSERT INTO devices (user_id,id,name,type,trusted,approved,first_seen,last_seen,last_ip,user_agent) VALUES (?,?,?,?,0,?,?,?,?,?)').run(user.id, dev.id, dev.name, dev.type, approved, t, t, ctx.ip, ctx.userAgent);
      device = db.prepare('SELECT * FROM devices WHERE user_id=? AND id=?').get(user.id, dev.id);
    }
    if (!device.approved) {
      const token = svc.issueToken(user.id, 'approve', DAY, { deviceId: dev.id });
      await mailer.send({ to: user.email, ...templates.approveDevice({ name: dev.name, ip: ctx.ip, url: `${cfg.publicUrl}/#/approve-device?token=${token}` }) });
      svc.createAlert(user.id, { severity: 'high', type: 'device_approval', title: 'New device waiting for approval', body: `${dev.name} tried to sign in from ${ctx.ip || 'an unknown address'}.`, dedupeKey: `approve:${dev.id}:${Math.floor(t / DAY)}` });
      svc.logActivity(user.id, 'device_approval_requested', { ip: ctx.ip, deviceId: dev.id, detail: { device: dev.name } });
      throw new HttpError(403, 'device_approval_required', 'This device must be approved from an already signed-in device or via the email we sent you.', { deviceId: dev.id });
    }
    db.prepare('UPDATE devices SET name=?, last_seen=?, last_ip=?, user_agent=? WHERE user_id=? AND id=?').run(dev.name, t, ctx.ip, ctx.userAgent, user.id, dev.id);

    const days = device.trusted ? cfg.trustedSessionDays : Math.min(30, Math.max(1, prefs.sessionLifetimeDays || cfg.sessionDays));
    const token = randomToken(32);
    const sessionId = uuid();
    db.prepare('INSERT INTO sessions (id,user_id,device_id,token_hash,created_at,last_seen,expires_at,ip,user_agent) VALUES (?,?,?,?,?,?,?,?,?)').run(sessionId, user.id, dev.id, sha256(token), t, t, t + days * DAY, ctx.ip, ctx.userAgent);
    svc.logActivity(user.id, 'login', { ip: ctx.ip, deviceId: dev.id, detail: { device: dev.name, newDevice: isNew && hasOtherDevices } });

    if (isNew && hasOtherDevices && prefs.loginNotifications !== false) {
      svc.createAlert(user.id, { severity: 'medium', type: 'new_device', title: 'New device signed in', body: `${dev.name} signed in from ${ctx.ip || 'an unknown address'}.` });
      await mailer.send({ to: user.email, ...templates.newDevice({ name: dev.name, ip: ctx.ip, when: new Date(t).toISOString() }) });
    }
    return {
      token, sessionId, deviceId: dev.id, expiresAt: t + days * DAY, newDevice: isNew,
      user: publicUser(user), protectedVaultKey: user.protected_vault_key, kdfIterations: user.kdf_iterations, vaultEpoch: user.vault_epoch,
    };
  });

  r.add('POST', '/api/auth/approve-device', {}, (ctx) => {
    rl.hit(`approve:${ctx.ip}`, cfg.rateLimit.auth);
    const tok = svc.peekToken(ctx.body.token, 'approve');
    if (!tok || !svc.consumeToken(tok.hash)) throw new HttpError(400, 'invalid_token', 'This approval link is invalid or has expired');
    db.prepare('UPDATE devices SET approved=1 WHERE user_id=? AND id=?').run(tok.userId, tok.meta.deviceId);
    svc.logActivity(tok.userId, 'device_approved', { ip: ctx.ip, deviceId: tok.meta.deviceId, detail: { via: 'email' } });
    return { ok: true };
  });

  r.add('POST', '/api/auth/logout', { auth: true }, (ctx) => {
    db.prepare('UPDATE sessions SET revoked=1 WHERE id=?').run(ctx.session.id);
    svc.logActivity(ctx.user.id, 'logout', { ip: ctx.ip, deviceId: ctx.device.id });
  });

  r.add('POST', '/api/auth/logout-all', { auth: true }, (ctx) => {
    svc.revokeSessions(ctx.user.id);
    svc.logActivity(ctx.user.id, 'logout_all', { ip: ctx.ip, deviceId: ctx.device.id });
  });

  r.add('POST', '/api/auth/forgot-password', {}, async (ctx) => {
    const em = vEmail(ctx.body.email);
    rl.hit(`forgot:${ctx.ip}`, 5, HOUR);
    rl.hit(`forgot:${em}`, 3, HOUR);
    const u = db.prepare('SELECT id FROM users WHERE email=?').get(em);
    if (u) {
      const token = svc.issueToken(u.id, 'reset', HOUR);
      svc.logActivity(u.id, 'password_reset_requested', { ip: ctx.ip });
      await mailer.send({ to: em, ...templates.reset(`${cfg.publicUrl}/#/reset?token=${token}`) });
    }
    return { ok: true };
  });

  // Returns the recovery-key-wrapped vault key so the client can unwrap it locally with the user's recovery key.
  r.add('POST', '/api/auth/recovery-material', {}, (ctx) => {
    rl.hit(`recmat:${ctx.ip}`, cfg.rateLimit.auth);
    const tok = svc.peekToken(ctx.body.token, 'reset');
    if (!tok) throw new HttpError(400, 'invalid_token', 'This reset link is invalid or has expired');
    const u = db.prepare('SELECT email, kdf_iterations, recovery_protected_key FROM users WHERE id=?').get(tok.userId);
    return { email: u.email, kdfIterations: u.kdf_iterations, recoveryProtectedVaultKey: u.recovery_protected_key };
  });

  r.add('POST', '/api/auth/reset-password', {}, async (ctx) => {
    const b = ctx.body;
    rl.hit(`reset:${ctx.ip}`, cfg.rateLimit.auth);
    const tok = svc.peekToken(b.token, 'reset');
    if (!tok) throw new HttpError(400, 'invalid_token', 'This reset link is invalid or has expired');
    rl.hit(`reset-token:${tok.hash}`, 6, HOUR);
    const mode = b.mode;
    if (mode !== 'recover' && mode !== 'wipe') throw bad('invalid_request', 'mode must be recover or wipe');
    const newAuth = b64Hash(b.newAuthHash, 'newAuthHash');
    const it = int(b.newKdfIterations, 'newKdfIterations', { min: cfg.minKdfIterations, max: 5_000_000 });
    const pvk = wrapped(b.newProtectedVaultKey, 'newProtectedVaultKey');
    const user = db.prepare('SELECT * FROM users WHERE id=?').get(tok.userId);

    let newRecoveryKey = user.recovery_protected_key;
    let newRecoveryAuth = user.recovery_auth_hash;
    if (mode === 'recover') {
      const proof = b64Hash(b.recoveryAuthHash, 'recoveryAuthHash');
      if (!(await verifySecret(proof, user.recovery_auth_hash))) throw new HttpError(401, 'invalid_recovery_key', 'That recovery key does not match this account');
    } else {
      newRecoveryKey = wrapped(b.newRecoveryProtectedVaultKey, 'newRecoveryProtectedVaultKey');
      newRecoveryAuth = await hashSecret(b64Hash(b.newRecoveryAuthHash, 'newRecoveryAuthHash'));
    }
    const newAuthStored = await hashSecret(newAuth);
    db.tx(() => {
      if (!svc.consumeToken(tok.hash)) throw new HttpError(400, 'invalid_token', 'This reset link was already used');
      db.prepare('UPDATE users SET auth_hash=?, kdf_iterations=?, protected_vault_key=?, recovery_protected_key=?, recovery_auth_hash=?, email_verified=1, failed_logins=0, locked_until=0, updated_at=? WHERE id=?')
        .run(newAuthStored, it, pvk, newRecoveryKey, newRecoveryAuth, now(), user.id);
      if (mode === 'wipe') {
        db.prepare('DELETE FROM vault_items WHERE user_id=?').run(user.id);
        db.prepare('DELETE FROM backups WHERE user_id=?').run(user.id);
        db.prepare('UPDATE users SET vault_epoch = vault_epoch + 1, seq = 0 WHERE id=?').run(user.id);
      }
      db.prepare('UPDATE tokens SET used=1 WHERE user_id=? AND purpose=?').run(user.id, 'reset');
      svc.revokeSessions(user.id);
    });
    svc.logActivity(user.id, mode === 'wipe' ? 'password_reset_wipe' : 'password_reset_recovered', { ip: ctx.ip });
    svc.createAlert(user.id, { severity: 'high', type: 'password_reset', title: mode === 'wipe' ? 'Password reset: vault was erased' : 'Master password reset with recovery key', body: 'All sessions were signed out.' });
    await mailer.send({ to: user.email, ...templates.passwordChanged() });
    return { ok: true, vaultErased: mode === 'wipe' };
  });
}
