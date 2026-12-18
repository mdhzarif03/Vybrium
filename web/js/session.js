// Persisted session metadata. The master password and the unwrapped vault key are NEVER persisted: after a reload
// the user must enter the master password again to unlock the (still encrypted) local vault.
const KEY = 'vybrium.session';
const DEV = 'vybrium.deviceId';
const THEME = 'vybrium.theme';

const read = (k) => { try { return localStorage.getItem(k); } catch { return null; } };
const write = (k, v) => { try { v === null ? localStorage.removeItem(k) : localStorage.setItem(k, v); } catch { /* storage blocked */ } };

export function loadSession() {
  try { return JSON.parse(read(KEY) || 'null'); } catch { return null; }
}
export const saveSession = (s) => write(KEY, JSON.stringify(s));
export const clearSession = () => write(KEY, null);

export function deviceId() {
  let id = read(DEV);
  if (!id) { id = crypto.randomUUID(); write(DEV, id); }
  return id;
}
export function deviceName() {
  const ua = navigator.userAgent;
  const browser = /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'Browser';
  const os = /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Mac OS/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : 'Unknown OS';
  return `${browser} on ${os} (web app)`;
}

export function applyTheme(theme) {
  const t = ['light', 'dark'].includes(theme) ? theme : 'system';
  if (t === 'system') document.documentElement.removeAttribute('data-theme');
  else document.documentElement.setAttribute('data-theme', t);
  write(THEME, t);
}
export const cachedTheme = () => read(THEME) || 'system';
