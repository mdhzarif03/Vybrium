// IndexedDB-backed storage for the Vault class. Only ciphertext and sync metadata are stored.
export class IdbStorage {
  constructor(name) { this.name = name; this._db = null; }
  _open() {
    if (this._db) return this._db;
    this._db = new Promise((resolve, reject) => {
      const req = indexedDB.open(this.name, 1);
      req.onupgradeneeded = () => {
        req.result.createObjectStore('meta');
        req.result.createObjectStore('records', { keyPath: 'id' });
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    return this._db;
  }
  async _tx(store, mode, fn) {
    const db = await this._open();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(store, mode);
      let out;
      Promise.resolve(fn(tx.objectStore(store))).then((v) => { out = v; });
      tx.oncomplete = () => resolve(out);
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
    });
  }
  _req = (r) => new Promise((res, rej) => { r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
  getMeta(k) { return this._tx('meta', 'readonly', (s) => this._req(s.get(k))); }
  setMeta(k, v) { return this._tx('meta', 'readwrite', (s) => { s.put(v, k); }); }
  allRecords() { return this._tx('records', 'readonly', (s) => this._req(s.getAll())); }
  putRecord(r) { return this._tx('records', 'readwrite', (s) => { s.put(JSON.parse(JSON.stringify(r))); }); }
  deleteRecord(id) { return this._tx('records', 'readwrite', (s) => { s.delete(id); }); }
  clearRecords() { return this._tx('records', 'readwrite', (s) => { s.clear(); }); }
  async clearAll() {
    await this._tx('records', 'readwrite', (s) => { s.clear(); });
    await this._tx('meta', 'readwrite', (s) => { s.clear(); });
  }
}
