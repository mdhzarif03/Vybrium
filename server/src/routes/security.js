import { HttpError, now, sha256, email as vEmail, bad, jsonParse } from '../util.js';
import { templates } from '../mail.js';

/** Checks one email via HIBP, records alerts for breaches, returns the breach names. */
export async function checkEmailBreaches(svc, userId, address, { notify = false, notifyTo = address } = {}) {
  const names = await svc.hibp.breachesFor(address);
  if (names.length) {
    const key = `breach:${address}:${sha256([...names].sort().join(',')).slice(0, 16)}`;
    const created = svc.createAlert(userId, {
      severity: 'high', type: 'breach', title: `${address} appears in ${names.length} known breach${names.length > 1 ? 'es' : ''}`,
      body: `Affected services: ${names.join(', ')}. Change those passwords and enable two-factor authentication.`, dedupeKey: key,
    });
    if (created && notify) await svc.mailer.send({ to: notifyTo, ...templates.breach({ email: address, breaches: names }) });
  }
  return names;
}

export function registerSecurity(r, svc) {
  const { db, hibp, rl } = svc;

  r.add('GET', '/api/security/status', { auth: true }, (ctx) => {
    const prefs = jsonParse(ctx.user.prefs, {});
    return {
      breachMonitoringAvailable: hibp.configured,
      breachMonitoringEnabled: !!prefs.breachMonitoring,
      lastChecked: ctx.user.last_breach_check || null,
      passwordExposureCheck: { method: 'k-anonymity', note: 'Password checks run in your browser against the Pwned Passwords range API; only the first 5 characters of a SHA-1 hash are sent, never the password.' },
    };
  });

  r.add('POST', '/api/security/breach-check', { auth: true }, async (ctx) => {
    if (!hibp.configured) throw new HttpError(501, 'breach_service_not_configured', 'Breach monitoring is not configured on this server. The administrator must set HIBP_API_KEY.');
    rl.hit(`breach:${ctx.user.id}`, 6, 3_600_000);
    let emails = ctx.body.emails;
    if (emails === undefined) emails = [ctx.user.email];
    if (!Array.isArray(emails) || !emails.length || emails.length > 10) throw bad('invalid_request', 'Provide between 1 and 10 email addresses');
    const unique = [...new Set(emails.map(vEmail))];
    const results = [];
    for (const e of unique) {
      const breaches = await checkEmailBreaches(svc, ctx.user.id, e);
      results.push({ email: e, breaches });
    }
    db.prepare('UPDATE users SET last_breach_check=? WHERE id=?').run(now(), ctx.user.id);
    svc.logActivity(ctx.user.id, 'breach_check', { ip: ctx.ip, deviceId: ctx.device.id, detail: { addresses: unique.length, exposed: results.filter((x) => x.breaches.length).length } });
    return { results, checkedAt: now() };
  });
}
