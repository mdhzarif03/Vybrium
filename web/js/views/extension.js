import { h, icon, pill, fmtDate, emptyState } from '../ui.js';

const BROWSERS = [
  { id: 'chrome', name: 'Google Chrome', store: 'Chrome Web Store', ext: 'zip',
    steps: ['Open the Chrome Web Store link (or, for the manual build, download the ZIP and unzip it).', 'Manual install: open chrome://extensions, switch on Developer mode, click "Load unpacked" and choose the unzipped folder.', 'Pin Vybrium to the toolbar, click it and sign in. Enter this server address on first run.'] },
  { id: 'edge', name: 'Microsoft Edge', store: 'Microsoft Edge Add-ons', ext: 'zip',
    steps: ['Open the Edge Add-ons link (or download the ZIP and unzip it).', 'Manual install: open edge://extensions, switch on Developer mode, click "Load unpacked" and choose the unzipped folder.', 'Pin Vybrium to the toolbar, click it and sign in.'] },
  { id: 'firefox', name: 'Mozilla Firefox', store: 'Firefox Add-ons', ext: 'zip',
    steps: ['Open the Firefox Add-ons link to install permanently.', 'Manual (temporary) install: open about:debugging#/runtime/this-firefox, click "Load Temporary Add-on" and select manifest.json inside the unzipped folder. Temporary add-ons are removed when Firefox restarts; permanent installs need a signed build from addons.mozilla.org.', 'Click the Vybrium toolbar button and sign in.'] },
];
const size = (n) => `${(n / 1024).toFixed(0)} KB`;

export default async function (app) {
  const root = h('div');
  let info = null; let err = null;
  try { info = await app.api.extensionInfo(); } catch (e) { err = e.message; }
  root.append(h('div', { class: 'page-head' }, h('h1', {}, 'Browser extension'), info?.extensionVersion && pill(`v${info.extensionVersion}`, 'accent')),
    h('p', { class: 'muted' }, 'The extension fills in passwords, offers to save new logins, shows your 2FA codes and syncs with this account. It uses the same encrypted vault as the web app.'),
    err && h('div', { class: 'notice danger' }, err),
    info && h('div', { class: 'grid cols-3' }, BROWSERS.map((b) => {
      const d = info.browsers[b.id];
      return h('div', { class: 'card' }, h('h2', {}, b.name),
        h('div', { class: 'dl' },
          d.storeUrl ? h('a', { class: 'btn primary', href: d.storeUrl, target: '_blank', rel: 'noopener noreferrer' }, icon('external'), `Open ${b.store}`) : h('button', { disabled: true }, `${b.store}: not published`),
          d.download ? h('a', { class: 'btn', href: d.download.url, download: true }, icon('download'), `Download ZIP (${size(d.download.size)})`) : h('button', { disabled: true }, 'Download unavailable'),
          d.download && h('div', { class: 'muted small mono', style: { wordBreak: 'break-all' } }, `SHA-256: ${d.download.sha256}`)),
        h('h3', { style: { marginTop: '1rem' } }, 'Install'), h('ol', { class: 'small', style: { paddingLeft: '1.1rem' } }, b.steps.map((s) => h('li', {}, s))));
    })),
    info && h('div', { class: 'card', style: { marginTop: '1rem' } }, h('h2', {}, 'Versions & updates'),
      h('dl', { class: 'kv' }, h('dt', {}, 'Server version'), h('dd', {}, info.serverVersion), h('dt', {}, 'Extension build'), h('dd', {}, info.extensionVersion ? `${info.extensionVersion}${info.builtAt ? ' (built ' + fmtDate(Date.parse(info.builtAt)) + ')' : ''}` : 'not built on this server')),
      h('p', { class: 'muted small' }, info.updates),
      h('p', { class: 'muted small' }, 'Verify downloads: compare the SHA-256 shown above with the output of ',
        h('code', {}, 'sha256sum vybrium-chrome-*.zip'), ' (Linux/macOS) or ', h('code', {}, 'Get-FileHash'), ' (Windows PowerShell). Or build it yourself from source: ', h('code', {}, 'npm run build:extension'), '.')),
    h('div', { class: 'card', style: { marginTop: '1rem' } }, h('h2', {}, 'Setup guide'),
      h('ol', {}, h('li', {}, 'Install the extension for your browser (above).'), h('li', {}, 'Click the Vybrium icon. On first run, enter this server\'s address: ', h('code', {}, location.origin)), h('li', {}, 'Sign in with your email and master password. Each browser is listed as a device under "Devices & sessions".'), h('li', {}, 'Visit a login page: Vybrium offers to fill matching logins, and asks to save new ones after you sign in.'), h('li', {}, 'The extension locks itself after inactivity (configurable) and works offline with your last synced data.')),
      h('p', { class: 'muted small' }, 'Tip: Vybrium only fills logins on the same website they were saved for, and never fills https logins on http pages.')));
  return root;
}
