import { now, jsonParse } from './util.js';
import { checkEmailBreaches } from './routes/security.js';

const DAY = 86_400_000;

export function startJobs(svc) {
  const { db, cfg, hibp, log } = svc;

  function cleanup() {
    const t = now();
    db.prepare('DELETE FROM tokens WHERE expires_at < ? OR used = 1').run(t - DAY);
    db.prepare('DELETE FROM sessions WHERE expires_at < ? OR (revoked = 1 AND last_seen < ?)').run(t - 30 * DAY, t - 30 * DAY);
    db.prepare('DELETE FROM vault_items WHERE deleted = 1 AND updated_at < ?').run(t - 180 * DAY); // tombstones
    db.prepare('DELETE FROM activity WHERE ts < ?').run(t - 365 * DAY);
  }

  async function breachMonitor() {
    if (!hibp.configured) return;
    const due = db.prepare('SELECT id, email, prefs FROM users WHERE last_breach_check < ?').all(now() - cfg.breachMonitorIntervalMs);
    for (const u of due) {
      if (!jsonParse(u.prefs, {}).breachMonitoring) continue;
      try {
        await checkEmailBreaches(svc, u.id, u.email, { notify: jsonParse(u.prefs, {}).securityEmails !== false });
        db.prepare('UPDATE users SET last_breach_check=? WHERE id=?').run(now(), u.id);
      } catch (e) {
        log.warn?.('[jobs] breach monitor:', e.message);
        break; // likely rate limited; retry next run
      }
      await new Promise((r) => setTimeout(r, 1700)); // stay under HIBP rate limits
    }
  }

  const run = (fn) => () => Promise.resolve().then(fn).catch((e) => log.error?.('[jobs] failed:', e.message));
  const timers = [setInterval(run(cleanup), 3_600_000), setInterval(run(breachMonitor), 3_600_000)];
  timers.forEach((t) => t.unref?.());
  run(cleanup)();
  return { stop: () => timers.forEach(clearInterval) };
}
