import fs from 'node:fs';
import path from 'node:path';

const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml',
  '.png': 'image/png', '.ico': 'image/x-icon', '.txt': 'text/plain; charset=utf-8', '.map': 'application/json',
  '.zip': 'application/zip', '.xpi': 'application/x-xpinstall', '.webmanifest': 'application/manifest+json',
};

function safeJoin(base, rel) {
  const full = path.resolve(base, '.' + path.sep + rel);
  return full === base || full.startsWith(base + path.sep) ? full : null;
}

export function serveStatic(cfg, req, res, pathname) {
  if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405, { Allow: 'GET, HEAD' }); return res.end(); }
  let base = cfg.webDir;
  let rel = pathname;
  if (pathname.startsWith('/shared/')) { base = cfg.sharedDir; rel = pathname.slice('/shared'.length); }
  else if (pathname.startsWith('/downloads/')) { base = cfg.downloadsDir; rel = pathname.slice('/downloads'.length); }
  if (rel === '/' || rel === '') rel = '/index.html';
  let decoded;
  try { decoded = decodeURIComponent(rel); } catch { res.writeHead(400); return res.end(); }
  if (decoded.includes('\0')) { res.writeHead(400); return res.end(); }
  const file = safeJoin(base, decoded);
  let st;
  try { st = file && fs.statSync(file); } catch { st = null; }
  if (!st || !st.isFile()) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end('Not found');
  }
  const ext = path.extname(file).toLowerCase();
  const etag = `W/"${st.size}-${Math.floor(st.mtimeMs)}"`;
  const headers = { 'Content-Type': MIME[ext] || 'application/octet-stream', 'Content-Length': st.size, ETag: etag, 'Cache-Control': 'no-cache' };
  if (pathname.startsWith('/downloads/') && (ext === '.zip' || ext === '.xpi')) headers['Content-Disposition'] = `attachment; filename="${path.basename(file)}"`;
  if (req.headers['if-none-match'] === etag) { res.writeHead(304, { ETag: etag }); return res.end(); }
  res.writeHead(200, headers);
  if (req.method === 'HEAD') return res.end();
  fs.createReadStream(file).pipe(res);
}
