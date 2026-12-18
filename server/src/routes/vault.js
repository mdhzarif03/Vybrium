import { HttpError, RAW, now, uuid, str, int, bad } from '../util.js';

const KINDS = new Set(['login', 'totp', 'passkey', 'folder', 'settings']);
const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const MAX_BLOB = 1_000_000;
const PULL_LIMIT = 500;

const wire = (r) => ({ id: r.id, kind: r.kind, blob: r.blob, revision: r.revision, deleted: !!r.deleted, updatedAt: r.updated_at });

export function registerVault(r, svc) {
  const { db, cfg } = svc;

  r.add('GET', '/api/vault/status', { auth: true }, (ctx) => {
    const u = db.prepare('SELECT seq, vault_epoch FROM users WHERE id=?').get(ctx.user.id);
    const c = db.prepare('SELECT COUNT(*) c FROM vault_items WHERE user_id=? AND deleted=0').get(ctx.user.id).c;
    return { seq: u.seq, epoch: u.vault_epoch, itemCount: c };
  });

  /**
   * One round trip: push local changes (optimistic concurrency by revision) and pull everything newer than `cursor`.
   * The server only handles opaque ciphertext blobs.
   */
  r.add('POST', '/api/vault/sync', { auth: true }, (ctx) => {
    const b = ctx.body;
    const cursor = int(b.cursor ?? 0, 'cursor', { min: 0 });
    const epoch = b.epoch === null || b.epoch === undefined ? null : int(b.epoch, 'epoch', { min: 1 });
    const changes = b.changes ?? [];
    if (!Array.isArray(changes) || changes.length > 500) throw bad('invalid_request', 'changes must be an array of at most 500 items');
    for (const c of changes) {
      if (!c || typeof c !== 'object') throw bad('invalid_request', 'Invalid change');
      if (typeof c.id !== 'string' || !ID_RE.test(c.id)) throw bad('invalid_request', 'Invalid item id');
      if (!KINDS.has(c.kind)) throw bad('invalid_request', 'Invalid item kind');
      int(c.baseRevision, 'baseRevision', { min: 0 });
      if (c.deleted !== undefined && typeof c.deleted !== 'boolean') throw bad('invalid_request', 'Invalid deleted flag');
      if (!c.deleted) {
        str(c.blob, 'blob', { min: 20, max: MAX_BLOB });
        if (!/^v1\.[A-Za-z0-9+/=]+\.[A-Za-z0-9+/=]+$/.test(c.blob)) throw bad('invalid_request', 'Invalid ciphertext format');
      }
    }

    const uid = ctx.user.id;
    const out = db.tx(() => {
      const u = db.prepare('SELECT seq, vault_epoch FROM users WHERE id=?').get(uid);
      if (epoch !== null && epoch !== u.vault_epoch) throw new HttpError(409, 'epoch_mismatch', 'The server vault was reset since your last sync', { serverEpoch: u.vault_epoch });
      let seq = u.seq;
      const applied = [];
      const conflicts = [];
      const skip = new Set();
      const t = now();
      const sel = db.prepare('SELECT * FROM vault_items WHERE user_id=? AND id=?');
      const ins = db.prepare('INSERT INTO vault_items (user_id,id,kind,blob,revision,seq,deleted,updated_at) VALUES (?,?,?,?,?,?,?,?)');
      const upd = db.prepare('UPDATE vault_items SET blob=?, revision=?, seq=?, deleted=?, updated_at=? WHERE user_id=? AND id=?');
      for (const c of changes) {
        const row = sel.get(uid, c.id);
        if (row && row.kind !== c.kind) throw bad('invalid_request', 'An item cannot change its kind');
        if (row && row.revision !== c.baseRevision) { conflicts.push({ id: c.id, server: wire(row) }); skip.add(c.id); continue; }
        const revision = row ? row.revision + 1 : Math.max(1, c.baseRevision + 1);
        seq += 1;
        const blob = c.deleted ? '' : c.blob;
        if (row) upd.run(blob, revision, seq, c.deleted ? 1 : 0, t, uid, c.id);
        else ins.run(uid, c.id, c.kind, blob, revision, seq, c.deleted ? 1 : 0, t);
        applied.push({ id: c.id, revision, seq });
        skip.add(c.id);
      }
      if (seq !== u.seq) db.prepare('UPDATE users SET seq=? WHERE id=?').run(seq, uid);
      const rows = db.prepare('SELECT * FROM vault_items WHERE user_id=? AND seq>? ORDER BY seq LIMIT ?').all(uid, cursor, PULL_LIMIT + 1);
      const hasMore = rows.length > PULL_LIMIT;
      const page = hasMore ? rows.slice(0, PULL_LIMIT) : rows;
      const items = page.filter((x) => !skip.has(x.id)).map(wire);
      const newCursor = hasMore ? page[page.length - 1].seq : seq;
      return { applied, conflicts, items, cursor: newCursor, hasMore, epoch: u.vault_epoch, serverTime: t };
    });

    if (out.applied.length) {
      svc.publish(uid, 'sync', { seq: out.cursor }, ctx.session.id);
      const last = db.prepare('SELECT last_auto_backup FROM users WHERE id=?').get(uid).last_auto_backup;
      if (now() - last > cfg.autoBackupIntervalMs) svc.snapshotBackup(uid, 'auto');
    }
    return out;
  });

  // Live "something changed" notifications (Server-Sent Events). Clients then call /api/vault/sync.
  r.add('GET', '/api/vault/events', { auth: true }, (ctx) => {
    const { res } = ctx;
    res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-store', Connection: 'keep-alive', 'X-Accel-Buffering': 'no' });
    res.write('retry: 5000\n\n');
    res.write(`event: hello\ndata: ${JSON.stringify({ ok: true })}\n\n`);
    const remove = svc.addStream(ctx.user.id, { res, sessionId: ctx.session.id });
    const ping = setInterval(() => { try { res.write(': ping\n\n'); } catch { /* closed */ } }, 25_000);
    ctx.req.on('close', () => { clearInterval(ping); remove(); });
    return RAW;
  });

  // ----- backups (server-side snapshots of ciphertext) -----
  const listBackups = (uid) => db.prepare('SELECT id, kind, created_at, item_count, size FROM backups WHERE user_id=? ORDER BY created_at DESC, rowid DESC').all(uid)
    .map((b) => ({ id: b.id, kind: b.kind, createdAt: b.created_at, itemCount: b.item_count, size: b.size }));

  r.add('GET', '/api/backups', { auth: true }, (ctx) => ({ backups: listBackups(ctx.user.id), autoBackupIntervalHours: cfg.autoBackupIntervalMs / 3_600_000 }));

  r.add('POST', '/api/backups', { auth: true }, (ctx) => {
    svc.snapshotBackup(ctx.user.id, 'manual');
    svc.logActivity(ctx.user.id, 'backup_created', { ip: ctx.ip, deviceId: ctx.device.id });
    ctx.status = 201;
    return { backups: listBackups(ctx.user.id) };
  });

  const getBackup = (ctx) => {
    const row = db.prepare('SELECT * FROM backups WHERE id=? AND user_id=?').get(ctx.params.id, ctx.user.id);
    if (!row) throw new HttpError(404, 'not_found', 'Backup not found');
    return row;
  };

  r.add('GET', '/api/backups/:id/download', { auth: true }, (ctx) => {
    const row = getBackup(ctx);
    svc.logActivity(ctx.user.id, 'backup_downloaded', { ip: ctx.ip, deviceId: ctx.device.id });
    return { id: row.id, kind: row.kind, createdAt: row.created_at, snapshot: JSON.parse(row.data) };
  });

  r.add('POST', '/api/backups/:id/restore', { auth: true }, (ctx) => {
    const row = getBackup(ctx);
    const snap = JSON.parse(row.data);
    const uid = ctx.user.id;
    svc.snapshotBackup(uid, 'auto'); // safety net before overwriting
    const stats = db.tx(() => {
      const u = db.prepare('SELECT seq, vault_epoch FROM users WHERE id=?').get(uid);
      if (snap.epoch !== u.vault_epoch) throw new HttpError(409, 'backup_incompatible', 'This backup belongs to an earlier vault (the vault was reset) and cannot be restored.');
      let seq = u.seq;
      const t = now();
      const inSnap = new Map(snap.items.map((i) => [i.id, i]));
      let restored = 0;
      let removed = 0;
      for (const cur of db.prepare('SELECT * FROM vault_items WHERE user_id=?').all(uid)) {
        const want = inSnap.get(cur.id);
        if (want) {
          if (cur.deleted || cur.blob !== want.blob) {
            seq += 1;
            db.prepare('UPDATE vault_items SET blob=?, revision=?, seq=?, deleted=0, updated_at=? WHERE user_id=? AND id=?').run(want.blob, cur.revision + 1, seq, t, uid, cur.id);
            restored++;
          }
          inSnap.delete(cur.id);
        } else if (!cur.deleted) {
          seq += 1;
          db.prepare("UPDATE vault_items SET blob='', revision=?, seq=?, deleted=1, updated_at=? WHERE user_id=? AND id=?").run(cur.revision + 1, seq, t, uid, cur.id);
          removed++;
        }
      }
      for (const want of inSnap.values()) {
        seq += 1;
        db.prepare('INSERT INTO vault_items (user_id,id,kind,blob,revision,seq,deleted,updated_at) VALUES (?,?,?,?,?,?,0,?)').run(uid, want.id, want.kind, want.blob, 1, seq, t);
        restored++;
      }
      db.prepare('UPDATE users SET seq=? WHERE id=?').run(seq, uid);
      return { restored, removed, seq };
    });
    svc.logActivity(uid, 'backup_restored', { ip: ctx.ip, deviceId: ctx.device.id, detail: { backupId: row.id, ...stats } });
    svc.publish(uid, 'sync', { seq: stats.seq });
    return { ok: true, ...stats };
  });

  r.add('DELETE', '/api/backups/:id', { auth: true }, (ctx) => {
    getBackup(ctx);
    db.prepare('DELETE FROM backups WHERE id=? AND user_id=?').run(ctx.params.id, ctx.user.id);
  });
}
