// Builds the extension zips, then writes dist/vybrium-<version>.zip containing the source tree
// (no node_modules, data, or .git) plus the prebuilt extension packages. Deterministic like the extension zips.
import { readdirSync, statSync, readFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { join, dirname, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { makeZip, buildExtension } from './build-extension.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const version = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')).version;
await buildExtension({ outDir: join(root, 'dist', 'extension'), version });

const skipDirs = new Set(['node_modules', 'data', '.git']);
const files = new Map(); 
(function walk(d) {
  for (const n of readdirSync(d).sort()) {
    const p = join(d, n);
    const rel = relative(root, p).split(sep).join('/');
    if (skipDirs.has(n)) continue;
    if (rel === 'dist') { walkDist(p); continue; }
    if (n === '.env' || n.endsWith('.sqlite') || n.endsWith('.log')) continue;
    if (statSync(p).isDirectory()) walk(p); else files.set(`vybrium-${version}/${rel}`, readFileSync(p));
  }
})(root);
function walkDist(d) { // keep only the final extension zips + info.json
  const ext = join(d, 'extension');
  for (const n of readdirSync(ext).sort()) if (n.endsWith('.zip') || n === 'info.json') files.set(`vybrium-${version}/dist/extension/${n}`, readFileSync(join(ext, n)));
}
const out = join(root, 'dist', `vybrium-${version}.zip`);
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, makeZip([...files].map(([name, data]) => ({ name, data }))));
console.log(`wrote ${out} (${files.size} files)`);
