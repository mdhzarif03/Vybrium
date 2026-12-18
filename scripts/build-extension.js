#!/usr/bin/env node
// Builds the browser extension for Chrome, Edge and Firefox into dist/extension/.
//   - dist/extension/<browser>/            unpacked extension (load via "Load unpacked" / about:debugging)
//   - dist/extension/vybrium-<browser>-<version>.zip   store-submission / manual-install packages
//   - dist/extension/info.json              metadata + SHA-256 checksums shown on the web app's download page
// No dependencies. ZIPs are deterministic (sorted entries, fixed timestamps), so the same source gives the same hash.
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const readJson = (p) => JSON.parse(fs.readFileSync(p, 'utf8'));

function* walk(dir, base = dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) yield* walk(full, base);
    else yield [path.relative(base, full).split(path.sep).join('/'), full];
  }
}

/** Minimal ZIP writer (deflate). entries: [{name, data: Buffer}] */
export function makeZip(entries) {
  const DOS_TIME = 0; const DOS_DATE = ((2000 - 1980) << 9) | (1 << 5) | 1; // 2000-01-01 00:00
  const chunks = []; const central = []; let offset = 0;
  for (const { name, data } of [...entries].sort((a, b) => (a.name < b.name ? -1 : 1))) {
    const nameBuf = Buffer.from(name, 'utf8');
    const comp = zlib.deflateRawSync(data, { level: 9 });
    const useDeflate = comp.length < data.length;
    const body = useDeflate ? comp : data;
    const crc = zlib.crc32(data) >>> 0;
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(0x0800, 6); local.writeUInt16LE(useDeflate ? 8 : 0, 8);
    local.writeUInt16LE(DOS_TIME, 10); local.writeUInt16LE(DOS_DATE, 12); local.writeUInt32LE(crc, 14); local.writeUInt32LE(body.length, 18); local.writeUInt32LE(data.length, 22); local.writeUInt16LE(nameBuf.length, 26); local.writeUInt16LE(0, 28);
    chunks.push(local, nameBuf, body);
    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0); cd.writeUInt16LE(20, 4); cd.writeUInt16LE(20, 6); cd.writeUInt16LE(0x0800, 8); cd.writeUInt16LE(useDeflate ? 8 : 0, 10);
    cd.writeUInt16LE(DOS_TIME, 12); cd.writeUInt16LE(DOS_DATE, 14); cd.writeUInt32LE(crc, 16); cd.writeUInt32LE(body.length, 20); cd.writeUInt32LE(data.length, 24); cd.writeUInt16LE(nameBuf.length, 28);
    cd.writeUInt32LE(0, 38); cd.writeUInt32LE(offset, 42);
    central.push(cd, nameBuf);
    offset += local.length + nameBuf.length + body.length;
  }
  const cdBuf = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(entries.length, 8); end.writeUInt16LE(entries.length, 10); end.writeUInt32LE(cdBuf.length, 12); end.writeUInt32LE(offset, 16);
  return Buffer.concat([...chunks, cdBuf, end]);
}

function manifestFor(target, version) {
  const icons = { 16: 'icons/icon16.png', 32: 'icons/icon32.png', 48: 'icons/icon48.png', 128: 'icons/icon128.png' };
  const m = {
    manifest_version: 3,
    name: 'Vybrium',
    version,
    description: 'Vybrium password manager and authenticator: autofill, save logins, 2FA codes and encrypted sync with your Vybrium account.',
    icons,
    action: { default_title: 'Vybrium', default_popup: 'popup.html', default_icon: icons },
    permissions: ['storage', 'alarms', 'activeTab'],
    content_scripts: [{ matches: ['http://*/*', 'https://*/*'], js: ['content.js'], run_at: 'document_idle', all_frames: false, match_about_blank: false }],
    content_security_policy: { extension_pages: "script-src 'self'; object-src 'self'" },
  };
  if (target === 'firefox') {
    m.background = { scripts: ['background.js'], type: 'module' };
    // Firefox requires an add-on ID. Change this to an address you control before publishing to addons.mozilla.org.
    m.browser_specific_settings = { gecko: { id: 'vybrium@example.invalid', strict_min_version: '115.0' } };
  } else {
    m.background = { service_worker: 'background.js', type: 'module' };
    m.minimum_chrome_version = '116';
  }
  return m;
}

export function buildExtension({ outDir = path.join(ROOT, 'dist', 'extension'), version } = {}) {
  version ||= readJson(path.join(ROOT, 'package.json')).version;
  fs.rmSync(outDir, { recursive: true, force: true });
  fs.mkdirSync(outDir, { recursive: true });
  const files = new Map(); // path in package -> Buffer
  const add = (to, from) => files.set(to, fs.readFileSync(from));
  for (const f of ['background.js', 'core.js', 'content.js', 'popup.html', 'popup.js', 'popup.css']) add(f, path.join(ROOT, 'extension/src', f));
  add('ui.js', path.join(ROOT, 'web/js/ui.js'));
  files.set('app.css', Buffer.from(fs.readFileSync(path.join(ROOT, 'web/css/app.css'), 'utf8').replaceAll('../fonts/', 'fonts/')));
  for (const f of ['geist-latin-wght-normal.woff2', 'geist-latin-ext-wght-normal.woff2', 'geist-mono-latin-wght-normal.woff2', 'LICENSE-Geist-OFL.txt']) add('fonts/' + f, path.join(ROOT, 'web/fonts', f));
  add('vendor/jsQR.js', path.join(ROOT, 'web/vendor/jsQR.js'));
  for (const [rel, full] of walk(path.join(ROOT, 'shared'))) add('shared/' + rel, full);
  for (const [rel, full] of walk(path.join(ROOT, 'extension/icons'))) add('icons/' + rel, full);
  files.set('README.txt', Buffer.from(`Vybrium browser extension ${version}\nSource: the Vybrium repository this package was built from (npm run build:extension). Unaudited software - see docs/threat-model.md.\n`));

  const info = { version, builtAt: new Date().toISOString(), files: {} };
  for (const target of ['chrome', 'edge', 'firefox']) {
    const pkg = new Map(files);
    pkg.set('manifest.json', Buffer.from(JSON.stringify(manifestFor(target, version), null, 2) + '\n'));
    const dir = path.join(outDir, target);
    for (const [rel, data] of pkg) { const p = path.join(dir, rel); fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, data); }
    const zip = makeZip([...pkg].map(([name, data]) => ({ name, data })));
    const name = `vybrium-${target}-${version}.zip`;
    fs.writeFileSync(path.join(outDir, name), zip);
    info.files[target] = { name, size: zip.length, sha256: crypto.createHash('sha256').update(zip).digest('hex') };
  }
  fs.writeFileSync(path.join(outDir, 'info.json'), JSON.stringify(info, null, 2));
  return { outDir, info };
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  const { outDir, info } = buildExtension();
  console.log(`Built Vybrium extension ${info.version} into ${path.relative(process.cwd(), outDir) || outDir}`);
  for (const [t, f] of Object.entries(info.files)) console.log(`  ${f.name}  ${(f.size / 1024).toFixed(0)} KB  sha256:${f.sha256}`);
}
