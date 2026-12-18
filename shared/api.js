// Thin fetch-based client for the Vybrium server API. Used by the web app and the browser extension.
export class ApiError extends Error {
  constructor(status, code, message, extra) {
    super(message || code || `HTTP ${status}`);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}

export class ApiClient {
  /**
   * @param {object} o
   * @param {string} o.baseUrl   '' for same-origin, or 'https://vault.example.com'
   * @param {() => string|null} o.getToken
   * @param {(err: ApiError) => void} [o.onUnauthorized]
   * @param {typeof fetch} [o.fetchImpl]
   */
  constructor({ baseUrl = '', getToken = () => null, onUnauthorized, fetchImpl } = {}) {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.getToken = getToken;
    this.onUnauthorized = onUnauthorized;
    this.fetch = fetchImpl || ((...a) => globalThis.fetch(...a));
  }

  async request(method, path, body, { auth = true, signal } = {}) {
    const headers = { Accept: 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const token = auth ? this.getToken() : null;
    if (token) headers.Authorization = 'Bearer ' + token;
    let res;
    try {
      res = await this.fetch(this.baseUrl + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), signal, cache: 'no-store' });
    } catch (e) {
      if (e.name === 'AbortError') throw e;
      const err = new ApiError(0, 'network_error', 'Cannot reach the server');
      err.offline = true;
      throw err;
    }
    let data = null;
    if (res.status !== 204) {
      const text = await res.text();
      if (text) { try { data = JSON.parse(text); } catch { data = { raw: text }; } }
    }
    if (!res.ok) {
      const err = new ApiError(res.status, data?.error?.code, data?.error?.message, data?.error?.extra);
      if (res.status === 401 && auth && token && this.onUnauthorized) this.onUnauthorized(err);
      throw err;
    }
    return data;
  }
  get = (p, o) => this.request('GET', p, undefined, o);
  post = (p, b = {}, o) => this.request('POST', p, b, o);
  patch = (p, b, o) => this.request('PATCH', p, b, o);
  del = (p, o) => this.request('DELETE', p, undefined, o);

  // public
  config = () => this.get('/api/config', { auth: false });
  prelogin = (email) => this.get('/api/auth/prelogin?email=' + encodeURIComponent(email), { auth: false });
  register = (b) => this.post('/api/auth/register', b, { auth: false });
  login = (b) => this.post('/api/auth/login', b, { auth: false });
  verifyEmail = (token) => this.post('/api/auth/verify-email', { token }, { auth: false });
  resendVerification = (email) => this.post('/api/auth/resend-verification', { email }, { auth: false });
  forgotPassword = (email) => this.post('/api/auth/forgot-password', { email }, { auth: false });
  recoveryMaterial = (token) => this.post('/api/auth/recovery-material', { token }, { auth: false });
  resetPassword = (b) => this.post('/api/auth/reset-password', b, { auth: false });
  approveDeviceByToken = (token) => this.post('/api/auth/approve-device', { token }, { auth: false });
  extensionInfo = () => this.get('/api/extension/info', { auth: false });

  // authenticated
  logout = () => this.post('/api/auth/logout');
  logoutAll = () => this.post('/api/auth/logout-all');
  account = () => this.get('/api/account');
  updateAccount = (b) => this.patch('/api/account', b);
  changePassword = (b) => this.post('/api/account/change-password', b);
  rotateRecovery = (b) => this.post('/api/account/recovery-key', b);
  deleteAccount = (authHash) => this.post('/api/account/delete', { authHash });
  sessions = () => this.get('/api/sessions');
  revokeSession = (id) => this.del('/api/sessions/' + encodeURIComponent(id));
  devices = () => this.get('/api/devices');
  updateDevice = (id, b) => this.patch('/api/devices/' + encodeURIComponent(id), b);
  removeDevice = (id) => this.del('/api/devices/' + encodeURIComponent(id));
  approveDevice = (id) => this.post('/api/devices/' + encodeURIComponent(id) + '/approve');
  activity = (limit = 50, before) => this.get(`/api/activity?limit=${limit}` + (before ? `&before=${before}` : ''));
  alerts = () => this.get('/api/alerts');
  markAlertRead = (id) => this.post('/api/alerts/' + id + '/read');
  markAllAlertsRead = () => this.post('/api/alerts/read-all');
  vaultStatus = () => this.get('/api/vault/status');
  vaultSync = (b) => this.post('/api/vault/sync', b);
  backups = () => this.get('/api/backups');
  createBackup = () => this.post('/api/backups');
  downloadBackup = (id) => this.get('/api/backups/' + id + '/download');
  restoreBackup = (id) => this.post('/api/backups/' + id + '/restore');
  deleteBackup = (id) => this.del('/api/backups/' + id);
  securityStatus = () => this.get('/api/security/status');
  breachCheck = (emails) => this.post('/api/security/breach-check', { emails });

  /** Server-sent events over fetch (so the Authorization header can be sent). Resolves when the stream ends. */
  async events(onEvent, signal) {
    const res = await this.fetch(this.baseUrl + '/api/vault/events', { headers: { Authorization: 'Bearer ' + this.getToken(), Accept: 'text/event-stream' }, signal, cache: 'no-store' });
    if (!res.ok || !res.body) throw new ApiError(res.status, 'sse_failed', 'Live updates unavailable');
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buf = '';
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return;
      buf += dec.decode(value, { stream: true });
      let idx;
      while ((idx = buf.indexOf('\n\n')) >= 0) {
        const chunk = buf.slice(0, idx);
        buf = buf.slice(idx + 2);
        let event = 'message';
        let data = '';
        for (const line of chunk.split('\n')) {
          if (line.startsWith('event:')) event = line.slice(6).trim();
          else if (line.startsWith('data:')) data += line.slice(5).trim();
        }
        if (data) { try { onEvent(event, JSON.parse(data)); } catch { /* ignore malformed */ } }
      }
    }
  }
}
