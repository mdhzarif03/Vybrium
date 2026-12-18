import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
export const ROOT = path.resolve(here, '../..');
export const VERSION = '0.1.1';

const int = (v, d) => (v === undefined || v === '' || Number.isNaN(Number(v)) ? d : Number(v));
const bool = (v, d) => (v === undefined || v === '' ? d : !['0', 'false', 'no', 'off'].includes(String(v).toLowerCase()));

export function loadConfig(overrides = {}) {
  const e = process.env;
  const mailTransport = e.MAIL_TRANSPORT || (e.SMTP_URL ? 'smtp' : 'console');
  const cfg = {
    port: int(e.PORT, 8787),
    host: e.HOST || '0.0.0.0',
    publicUrl: (e.PUBLIC_URL || 'http://localhost:8787').replace(/\/+$/, ''),
    dataDir: path.resolve(e.VYBRIUM_DATA_DIR || path.join(ROOT, 'data')),
    dbPath: e.VYBRIUM_DB_PATH || null, // defaults to <dataDir>/vybrium.sqlite
    webDir: path.join(ROOT, 'web'),
    sharedDir: path.join(ROOT, 'shared'),
    downloadsDir: path.resolve(e.VYBRIUM_DOWNLOADS_DIR || path.join(ROOT, 'dist', 'extension')),
    registrationOpen: bool(e.REGISTRATION_OPEN, true),
    mailTransport,
    smtpUrl: e.SMTP_URL || '',
    mailFrom: e.MAIL_FROM || 'Vybrium <no-reply@localhost>',
    // Without a real mail transport nobody can receive the verification email, so it is not enforced by default.
    requireEmailVerification: bool(e.REQUIRE_EMAIL_VERIFICATION, mailTransport === 'smtp'),
    defaultKdfIterations: int(e.KDF_ITERATIONS, 600_000),
    minKdfIterations: int(e.MIN_KDF_ITERATIONS, 300_000),
    trustProxy: bool(e.TRUST_PROXY, false),
    corsOrigins: (e.CORS_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean),
    sessionDays: int(e.SESSION_DAYS, 7),
    trustedSessionDays: int(e.TRUSTED_SESSION_DAYS, 30),
    autoBackupIntervalMs: int(e.AUTO_BACKUP_INTERVAL_HOURS, 6) * 3_600_000,
    backupsKeep: int(e.BACKUPS_KEEP, 10),
    hibpApiKey: e.HIBP_API_KEY || '',
    breachMonitorIntervalMs: int(e.BREACH_MONITOR_INTERVAL_HOURS, 24) * 3_600_000,
    maxBodyBytes: int(e.MAX_BODY_BYTES, 8 * 1024 * 1024),
    rateLimit: { auth: int(e.RATE_LIMIT_AUTH_PER_MIN, 10), api: int(e.RATE_LIMIT_API_PER_MIN, 600) },
    lockoutThreshold: int(e.LOCKOUT_THRESHOLD, 10),
    lockoutMinutes: int(e.LOCKOUT_MINUTES, 15),
    extension: {
      chromeStoreUrl: e.CHROME_STORE_URL || '',
      firefoxStoreUrl: e.FIREFOX_STORE_URL || '',
      edgeStoreUrl: e.EDGE_STORE_URL || '',
    },
    runJobs: bool(e.RUN_JOBS, true),
    ...overrides,
  };
  cfg.dbPath = cfg.dbPath || path.join(cfg.dataDir, 'vybrium.sqlite');
  return cfg;
}
