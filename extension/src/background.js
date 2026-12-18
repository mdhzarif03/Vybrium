// Service worker (Chrome/Edge) / event page (Firefox). Thin wiring around core.js.
import { createCore } from './core.js';

const ext = globalThis.browser ?? globalThis.chrome;
const ua = navigator.userAgent;
const isFirefox = /Firefox\//.test(ua);
const deviceType = isFirefox ? 'firefox' : /Edg\//.test(ua) ? 'edge' : 'chrome';
const label = { firefox: 'Firefox', edge: 'Edge', chrome: 'Chrome' }[deviceType];
const os = /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android' : /Mac OS/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : '';

const core = createCore({ ext, deviceType, deviceName: `${label} extension${os ? ' on ' + os : ''}` });

ext.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // Only our own extension pages and content scripts can reach this listener.
  if (sender.id !== ext.runtime.id) return false;
  core.handle(msg, sender).then((data) => sendResponse({ ok: true, data }), (e) => sendResponse({ ok: false, error: e.message, code: e.code || null, offline: !!e.offline }));
  return true; // async response
});
ext.alarms.onAlarm.addListener((a) => { core.onAlarm(a.name).catch(() => {}); });
ext.runtime.onStartup?.addListener(() => { core.init().catch(() => {}); });
ext.runtime.onInstalled?.addListener(() => { core.init().catch(() => {}); });

// Keep the toolbar badge informative: a lock marker when locked.
async function badge() {
  try {
    await core.init();
    const st = core.state();
    ext.action.setBadgeText({ text: st.status === 'in' ? '' : st.status === 'locked' ? '🔒' : '' });
    ext.action.setBadgeBackgroundColor?.({ color: '#3b5bdb' });
  } catch { /* ignore */ }
}
ext.alarms.onAlarm.addListener(badge);
ext.runtime.onMessage.addListener(() => { setTimeout(badge, 300); return false; });
badge();
