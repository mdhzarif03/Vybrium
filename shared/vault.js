// Client-side vault: decrypts records into memory, persists only ciphertext, and syncs with the server.
//
// Record kinds (visible to the server as metadata): login, totp, passkey, folder, settings.
// Everything else (names, URLs, usernames, passwords, notes, tags, folders...) lives inside the encrypted payload.
import { encryptRecord, decryptRecord, importVaultKey, randomId } from './crypto.js';

export const KINDS = ['login', 'totp', 'passkey', 'folder', 'settings'];
export const SETTINGS_ID = 'settings';
export const DEFAULT_SETTINGS = {
  theme: 'system',
  language: 'en',
  autoLockMinutes: 15,
  clipboardClearSeconds: 30,
  autoSync: true,
  conflictPolicy: 'keep-both', // manual | newest | keep-both
  defaultReminderDays: 180,
  generator: { length: 20, uppercase: true, lowercase: true, numbers: true, symbols: true, excludeAmbiguous: false, mode: 'password', words: 5 },
};
export const CATEGORIES = ['General', 'Email', 'Finance', 'Social', 'Shopping', 'Work', 'Development', 'Entertainment', 'Government', 'Other'];

export class MemoryStorage {
  constructor() { this.meta = new Map(); this.recs = new Map(); }
  async getMeta(k) { return this.meta.get(k); }
  async setMeta(k, v) { this.meta.set(k, v); }
  async allRecords() { return [...this.recs.values()].map((r) => structuredClone(r)); }
  async putRecord(r) { this.recs.set(r.id, structuredClone(r)); }
  async deleteRecord(id) { this.recs.delete(id); }
  async clearRecords() { this.recs.clear(); }
  async clearAll() { this.recs.clear(); this.meta.clear(); }
}

export class Vault {
  constructor({ storage, api = null }) {
    this.storage = storage;
    this.api = api;
    this.key = null;
    this.records = new Map(); // id -> stored record (ciphertext + sync metadata)
    this.items = new Map(); // id -> decrypted {id, kind, ...payload}
    this.undecryptable = new Set();
    this.listeners = new Set();
    this.status = { syncing: false, lastSyncAt: null, error: null, offline: false };
    this._sync = null;
  }

  // ----- lifecycle -----
  on(fn) { this.listeners.add(fn); return () => this.listeners.delete(fn); }
  emit(type = 'change') { for (const fn of this.listeners) { try { fn(type); } catch { /* listener errors must not break the vault */ } } }
  get unlocked() { return !!this.key; }

  async unlock(vaultKeyBytes) {
    this.key = await importVaultKey(vaultKeyBytes);
    await this.load();
  }
  lock() {
    this.key = null;
    this.items.clear();
    this.records.clear();
    this.undecryptable.clear();
    this.emit('lock');
  }
  async load() {
    this.records.clear();
    this.items.clear();
    this.undecryptable.clear();
    for (const r of await this.storage.allRecords()) {
      this.records.set(r.id, r);
      if (!r.deleted) await this._decryptInto(r);
    }
    this.status.lastSyncAt = (await this.storage.getMeta('lastSyncAt')) || null;
    this.emit('load');
  }
  async _decryptInto(r) {
    try {
      const data = await decryptRecord(this.key, r.id, r.blob);
      this.items.set(r.id, { ...data, id: r.id, kind: r.kind });
      this.undecryptable.delete(r.id);
    } catch {
      this.undecryptable.add(r.id);
      this.items.delete(r.id);
    }
  }

  // ----- reading -----
  all(kind) { return [...this.items.values()].filter((i) => !kind || i.kind === kind); }
  get(id) { return this.items.get(id); }
  logins() { return this.all('login'); }
  totps() { return this.all('totp'); }
  passkeys() { return this.all('passkey'); }
  folders() { return this.all('folder').sort((a, b) => a.name.localeCompare(b.name)); }
  tags() { return [...new Set(this.all().flatMap((i) => i.tags || []))].sort((a, b) => a.localeCompare(b)); }
  settings() { return { ...DEFAULT_SETTINGS, ...(this.items.get(SETTINGS_ID) || {}), generator: { ...DEFAULT_SETTINGS.generator, ...(this.items.get(SETTINGS_ID)?.generator || {}) } }; }
  pendingCount() { return [...this.records.values()].filter((r) => r.dirty).length; }
  conflicts() { return [...this.records.values()].filter((r) => r.conflict).map((r) => ({ id: r.id, kind: r.kind, local: this.items.get(r.id) || null, serverDeleted: !!r.conflict.server.deleted })); }

  // ----- writing -----
  async save(kind, data, id = null) {
    if (!this.key) throw new Error('Vault is locked');
    if (!KINDS.includes(kind)) throw new Error('Unknown record kind');
    id = id || randomId();
    const prev = this.items.get(id);
    const rec0 = this.records.get(id);
    const now = new Date().toISOString();
    const payload = { ...data };
    delete payload.id;
    delete payload.kind;
    payload.createdAt = prev?.createdAt || payload.createdAt || now;
    payload.updatedAt = now;
    if (kind === 'login') {
      payload.passwordHistory = [...(prev?.passwordHistory || payload.passwordHistory || [])];
      if (prev && prev.password && prev.password !== payload.password) {
        payload.passwordHistory.unshift({ password: prev.password, changedAt: prev.passwordUpdatedAt || prev.updatedAt || now });
        payload.passwordHistory = payload.passwordHistory.slice(0, 10);
        payload.passwordUpdatedAt = now;
      } else {
        payload.passwordUpdatedAt = prev?.passwordUpdatedAt || payload.passwordUpdatedAt || now;
      }
    }
    const blob = await encryptRecord(this.key, id, payload);
    const rec = { id, kind, blob, revision: rec0?.revision || 0, deleted: false, dirty: 1, lv: (rec0?.lv || 0) + 1, updatedAt: now };
    if (rec0?.conflict) rec.conflict = rec0.conflict;
    this.records.set(id, rec);
    this.items.set(id, { ...payload, id, kind });
    await this.storage.putRecord(rec);
    this.emit('change');
    return this.items.get(id);
  }

  async remove(id) {
    const rec0 = this.records.get(id);
    if (!rec0) return;
    this.items.delete(id);
    if (!rec0.revision) {
      // never reached the server
      this.records.delete(id);
      await this.storage.deleteRecord(id);
    } else {
      const rec = { id, kind: rec0.kind, blob: '', revision: rec0.revision, deleted: true, dirty: 1, lv: (rec0.lv || 0) + 1, updatedAt: new Date().toISOString() };
      this.records.set(id, rec);
      await this.storage.putRecord(rec);
    }
    this.emit('change');
  }

  async saveSettings(patch) {
    return this.save('settings', { ...this.settings(), ...patch }, SETTINGS_ID);
  }

  // ----- sync -----
  sync() {
    if (!this.api) return Promise.reject(new Error('No server connection configured'));
    if (!this._sync) this._sync = this._doSync().finally(() => { this._sync = null; });
    return this._sync;
  }

  async _doSync() {
    this.status = { ...this.status, syncing: true, error: null };
    this.emit('status');
    const stats = { pushed: 0, pulled: 0, conflicts: 0 };
    try {
      let cursor = (await this.storage.getMeta('cursor')) || 0;
      let epoch = (await this.storage.getMeta('epoch')) ?? null;
      let epochRetried = false;
      for (let round = 0; round < 50; round++) {
        const dirty = [...this.records.values()].filter((r) => r.dirty && !r.conflict).slice(0, 200);
        const changes = dirty.map((r) => ({ id: r.id, kind: r.kind, blob: r.blob, baseRevision: r.revision, deleted: !!r.deleted }));
        const sentLv = new Map(dirty.map((r) => [r.id, r.lv]));
        let resp;
        try {
          resp = await this.api.vaultSync({ cursor, epoch, changes });
        } catch (e) {
          if (e.code === 'epoch_mismatch' && !epochRetried) {
            epochRetried = true;
            await this._resetForNewEpoch(e.extra.serverEpoch);
            cursor = 0;
            epoch = e.extra.serverEpoch;
            continue;
          }
          throw e;
        }
        if (epoch === null || epoch !== resp.epoch) { epoch = resp.epoch; await this.storage.setMeta('epoch', epoch); }

        for (const a of resp.applied) {
          const rec = this.records.get(a.id);
          if (!rec) continue;
          rec.revision = a.revision;
          if (rec.lv === sentLv.get(a.id)) rec.dirty = 0;
          stats.pushed++;
          if (rec.deleted && !rec.dirty) { this.records.delete(a.id); await this.storage.deleteRecord(a.id); } else await this.storage.putRecord(rec);
        }
        for (const c of resp.conflicts) {
          const rec = this.records.get(c.id);
          if (rec) { stats.conflicts++; await this._handleConflict(rec, c.server); }
        }
        for (const it of resp.items) { stats.pulled++; await this._applyRemote(it); }

        cursor = resp.cursor;
        await this.storage.setMeta('cursor', cursor);
        const moreLocal = [...this.records.values()].some((r) => r.dirty && !r.conflict);
        if (!resp.hasMore && !moreLocal) break;
      }
      const at = new Date().toISOString();
      await this.storage.setMeta('lastSyncAt', at);
      this.status = { syncing: false, lastSyncAt: at, error: null, offline: false };
      this.emit('synced');
      return stats;
    } catch (e) {
      this.status = { ...this.status, syncing: false, error: e.message, offline: !!e.offline };
      this.emit('status');
      throw e;
    }
  }

  async _resetForNewEpoch(serverEpoch) {
    // The server's vault was wiped/replaced (e.g. password reset without recovery key). Drop synced copies, keep unsynced local work.
    for (const r of [...this.records.values()]) {
      if (r.dirty && !r.deleted) { r.revision = 0; delete r.conflict; await this.storage.putRecord(r); }
      else { this.records.delete(r.id); this.items.delete(r.id); await this.storage.deleteRecord(r.id); }
    }
    await this.storage.setMeta('cursor', 0);
    await this.storage.setMeta('epoch', serverEpoch);
  }

  async _applyRemote(it) {
    const local = this.records.get(it.id);
    if (local?.dirty && local.revision < it.revision) return this._handleConflict(local, it);
    const rec = { id: it.id, kind: it.kind, blob: it.blob, revision: it.revision, deleted: !!it.deleted, dirty: 0, lv: local?.lv || 0, updatedAt: it.updatedAt };
    if (rec.deleted) { this.records.delete(it.id); this.items.delete(it.id); await this.storage.deleteRecord(it.id); }
    else { this.records.set(it.id, rec); await this.storage.putRecord(rec); await this._decryptInto(rec); }
  }

  async _handleConflict(rec, server) {
    rec.conflict = { server };
    await this.storage.putRecord(rec);
    // Settings are never worth a manual prompt: the most recently edited copy wins.
    const policy = rec.kind === 'settings' ? 'newest' : this.settings().conflictPolicy;
    if (policy === 'manual') return;
    if (server.deleted) return this.resolveConflict(rec.id, 'local');
    if (policy === 'newest') {
      let remoteTime = 0;
      try { remoteTime = Date.parse((await decryptRecord(this.key, rec.id, server.blob)).updatedAt) || 0; } catch { /* treat as old */ }
      const localTime = Date.parse(this.items.get(rec.id)?.updatedAt) || 0;
      return this.resolveConflict(rec.id, localTime >= remoteTime ? 'local' : 'remote');
    }
    return this.resolveConflict(rec.id, 'both');
  }

  /** choice: 'local' (overwrite server), 'remote' (discard my edit), 'both' (keep my edit as a copy) */
  async resolveConflict(id, choice) {
    const rec = this.records.get(id);
    if (!rec?.conflict) return;
    const server = rec.conflict.server;
    const mine = this.items.get(id);
    if (choice === 'local') {
      rec.revision = server.revision;
      rec.dirty = 1;
      rec.lv = (rec.lv || 0) + 1;
      delete rec.conflict;
      if (rec.deleted) rec.deleted = false;
      await this.storage.putRecord(rec);
    } else {
      if (choice === 'both' && mine) {
        const copy = { ...mine };
        delete copy.id;
        delete copy.kind;
        if (copy.name) copy.name = copy.name + ' (conflict copy)';
        await this.save(rec.kind, copy, randomId());
      }
      const adopted = { id, kind: server.kind, blob: server.blob, revision: server.revision, deleted: !!server.deleted, dirty: 0, lv: rec.lv || 0, updatedAt: server.updatedAt };
      if (adopted.deleted) { this.records.delete(id); this.items.delete(id); await this.storage.deleteRecord(id); }
      else { this.records.set(id, adopted); await this.storage.putRecord(adopted); await this._decryptInto(adopted); }
    }
    this.emit('change');
  }

  /** Ciphertext-only snapshot for encrypted export. */
  exportRecords() {
    return [...this.records.values()].filter((r) => !r.deleted).map((r) => ({ id: r.id, kind: r.kind, blob: r.blob }));
  }
}
