import { createApp } from './app.js';

const app = createApp();
const addr = await app.listen();
const { cfg } = app;
console.log(`Vybrium ${app.version} listening on http://${addr.address}:${addr.port}`);
console.log(`  public URL : ${cfg.publicUrl}`);
console.log(`  data       : ${cfg.dbPath}`);
console.log(`  mail       : ${cfg.mailTransport}${cfg.mailTransport === 'console' ? '  (messages are printed here; configure SMTP_URL for real email)' : ''}`);
console.log(`  signup     : ${cfg.registrationOpen ? 'open' : 'closed'}   email verification required: ${cfg.requireEmailVerification}`);
if (!cfg.publicUrl.startsWith('https://') && !/localhost|127\.0\.0\.1/.test(cfg.publicUrl)) {
  console.warn('WARNING: PUBLIC_URL is not https. Serve Vybrium behind TLS; never expose it over plain HTTP.');
}

const shutdown = async (sig) => {
  console.log(`\n${sig} received, shutting down...`);
  await app.close();
  process.exit(0);
};
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
