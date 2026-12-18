import fs from 'node:fs';
import path from 'node:path';
import { VERSION } from '../config.js';

export function registerMisc(r, svc) {
  const { cfg } = svc;

  // Extension distribution metadata. Store URLs come from the environment; local zips come from `npm run build:extension`.
  r.add('GET', '/api/extension/info', {}, () => {
    let built = null;
    try { built = JSON.parse(fs.readFileSync(path.join(cfg.downloadsDir, 'info.json'), 'utf8')); } catch { /* not built yet */ }
    const browsers = {};
    for (const [key, storeUrl] of [['chrome', cfg.extension.chromeStoreUrl], ['firefox', cfg.extension.firefoxStoreUrl], ['edge', cfg.extension.edgeStoreUrl]]) {
      const file = built?.files?.[key];
      browsers[key] = {
        storeUrl: storeUrl || null,
        download: file ? { url: `/downloads/${file.name}`, size: file.size, sha256: file.sha256 } : null,
        version: built?.version || null,
      };
    }
    return {
      serverVersion: VERSION,
      extensionVersion: built?.version || null,
      builtAt: built?.builtAt || null,
      browsers,
      updates: built
        ? 'Extensions installed from a store update automatically. Manually installed builds must be replaced with the newer download.'
        : 'No extension packages have been built on this server. Run "npm run build:extension" (see docs/self-hosting.md).',
    };
  });
}
