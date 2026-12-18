import { h, icon, field, pill, confirmDialog, promptPassword, modal, strengthBar, toast, fill } from '../ui.js';
import { changePasswordFlow, rotateRecoveryFlow } from '/shared/flows.js';
import { deriveMasterKeys } from '/shared/crypto.js';
import { estimateStrength } from '/shared/strength.js';
import { LANGUAGES } from '../i18n.js';
import { showRecoveryKey } from './auth.js';

export default async function (app) {
  const v = app.vault;
  const root = h('div');
  let prefs = app.session.user.prefs || {};
  let displayName = app.session.user.displayName || '';
  try { const a = await app.api.account(); prefs = a.user.prefs; displayName = a.user.displayName; app.updateSession({ user: a.user }); } catch { /* offline: show cached */ }
  const vs = () => v.settings();

  const saveAccount = async (patch) => {
    try { const r = await app.api.updateAccount(patch); prefs = r.user.prefs; displayName = r.user.displayName; app.updateSession({ user: r.user }); toast('Saved', 'success', 1500); } catch (e) { toast(e.offline ? 'You are offline: this setting is stored on the server' : e.message, 'error'); }
  };
  const bool = (label, hint, checked, onchange) => h('label', { class: 'check', style: { alignItems: 'flex-start' } }, h('input', { type: 'checkbox', checked, onchange: (e) => onchange(e.target.checked) }), h('span', {}, label, hint && h('div', { class: 'hint' }, hint)));
  const sel = (opts, value, onchange, label) => h('select', { 'aria-label': label, onchange: (e) => onchange(e.target.value) }, opts.map(([val, l]) => h('option', { value: String(val), selected: String(val) === String(value) }, l)));

  async function changePassword() {
    await modal({
      title: 'Change master password',
      render: (close) => {
        const cur = h('input', { type: 'password', autocomplete: 'current-password', autofocus: true });
        const n1 = h('input', { type: 'password', autocomplete: 'new-password' });
        const n2 = h('input', { type: 'password', autocomplete: 'new-password' });
        const meter = h('div'); const err = h('div', { class: 'notice danger', hidden: true });
        n1.addEventListener('input', () => fill(meter, n1.value ? strengthBar(estimateStrength(n1.value, [app.session.email])) : ''));
        const go = async () => {
          err.hidden = true;
          try {
            if (n1.value.length < 12) throw new Error('Use at least 12 characters');
            if (estimateStrength(n1.value, [app.session.email]).score < 2) throw new Error('That password is too easy to guess');
            if (n1.value !== n2.value) throw new Error('The new passwords do not match');
            const r = await changePasswordFlow(app.api, { email: app.session.email, currentPassword: cur.value, newPassword: n1.value, vaultKeyBytes: app.keyBytes, kdfIterations: app.session.kdfIterations });
            app.updateSession({ protectedVaultKey: r.protectedVaultKey, kdfIterations: r.kdfIterations });
            toast('Master password changed. Other devices were signed out.', 'success', 6000);
            close(true);
          } catch (e) { err.textContent = e.status === 401 ? 'Current master password is incorrect' : e.message; err.hidden = false; }
        };
        return h('div', { class: 'modal-body' }, err, field('Current master password', cur), field('New master password', n1), meter, field('Confirm new master password', n2),
          h('p', { class: 'hint' }, 'Your vault stays intact: only the key that protects it is re-wrapped. All other devices are signed out.'),
          h('div', { class: 'row end' }, h('button', { onclick: () => close(false) }, 'Cancel'), h('button', { class: 'primary', onclick: go }, 'Change password')));
      },
    });
  }
  async function newRecoveryKey() {
    const pw = await promptPassword('Generate a new recovery key', 'This invalidates your old recovery key. Enter your master password to continue.');
    if (!pw) return;
    try {
      const key = await rotateRecoveryFlow(app.api, { email: app.session.email, password: pw, kdfIterations: app.session.kdfIterations, vaultKeyBytes: app.keyBytes });
      await showRecoveryKey(key, app.session.email);
    } catch (e) { toast(e.status === 401 ? 'Incorrect master password' : e.message, 'error'); }
  }
  async function deleteAccount() {
    if (!(await confirmDialog('Delete account', 'This permanently deletes your account, vault, backups and activity from the server and signs out every device. It cannot be undone. Export a backup first if you might need your data.', { danger: true, confirmLabel: 'Continue' }))) return;
    const pw = await promptPassword('Confirm account deletion', 'Enter your master password to permanently delete your account.');
    if (!pw) return;
    try {
      const { authHash } = await deriveMasterKeys(pw, app.session.email, app.session.kdfIterations);
      await app.api.deleteAccount(authHash);
      app.logout({ remote: false, message: 'Your account was deleted.' });
    } catch (e) { toast(e.status === 401 ? 'Incorrect master password' : e.message, 'error'); }
  }

  function draw() {
    const s = vs();
    fill(root, 
      h('div', { class: 'page-head' }, h('h1', {}, 'Settings')),
      h('div', { class: 'card' }, h('h2', {}, 'Profile'),
        h('div', { class: 'grid cols-2' }, field('Display name', h('input', { value: displayName, maxlength: 80, onchange: (e) => saveAccount({ displayName: e.target.value.trim() }) })), field('Email', h('input', { value: app.session.email, readOnly: true }), app.session.user.emailVerified ? 'Verified' : 'Not verified. Use the link we emailed you.'))),
      h('div', { class: 'card' }, h('h2', {}, 'Appearance & language'),
        h('div', { class: 'grid cols-2' }, field('Theme', sel([['system', 'Match system'], ['light', 'Light'], ['dark', 'Dark']], s.theme, (val) => v.saveSettings({ theme: val }), 'Theme')),
          field('Language', sel(Object.entries(LANGUAGES), s.language, (val) => { v.saveSettings({ language: val }); app.route(); }, 'Language'), 'Only the navigation is translated so far; everything else stays in English.'))),
      h('div', { class: 'card' }, h('h2', {}, 'Security'),
        h('div', { class: 'grid cols-2' },
          field('Lock vault after inactivity', sel([[0, 'Never'], [1, '1 minute'], [5, '5 minutes'], [15, '15 minutes'], [30, '30 minutes'], [60, '1 hour']], s.autoLockMinutes, (val) => { v.saveSettings({ autoLockMinutes: Number(val) }); app._applySettings(); app._resetLock?.(); }, 'Auto-lock'), 'Synced to all your devices. Locking keeps the encrypted copy so you can unlock offline.'),
          field('Clear copied passwords after', sel([[0, 'Never'], [10, '10 seconds'], [30, '30 seconds'], [60, '1 minute'], [120, '2 minutes']], s.clipboardClearSeconds, (val) => v.saveSettings({ clipboardClearSeconds: Number(val) }), 'Clipboard clearing')),
          field('Default password reminder', sel([[0, 'Never'], [90, '90 days'], [180, '180 days'], [365, '1 year']], s.defaultReminderDays, (val) => v.saveSettings({ defaultReminderDays: Number(val) }), 'Password reminder')),
          field('Session length (this account)', sel([[1, '1 day'], [7, '7 days'], [14, '14 days'], [30, '30 days']], prefs.sessionLifetimeDays || 7, (val) => saveAccount({ prefs: { sessionLifetimeDays: Number(val) } }), 'Session length'), 'Trusted devices stay signed in longer.')),
        bool('Require approval for new devices', 'A new device must be approved from a signed-in device or via an email link before it can sign in.', !!prefs.requireDeviceApproval, (c) => saveAccount({ prefs: { requireDeviceApproval: c } })),
        h('div', { class: 'row', style: { marginTop: '1rem' } }, h('button', { onclick: changePassword }, icon('key'), 'Change master password'), h('button', { onclick: newRecoveryKey }, icon('shield'), 'Generate new recovery key'))),
      h('div', { class: 'card' }, h('h2', {}, 'Notifications & privacy'),
        bool('Notify me of sign-ins from new devices', 'Shows an alert and sends an email.', prefs.loginNotifications !== false, (c) => saveAccount({ prefs: { loginNotifications: c } })),
        bool('Security emails (breach alerts)', undefined, prefs.securityEmails !== false, (c) => saveAccount({ prefs: { securityEmails: c } })),
        bool('Automatic email breach monitoring', app.cfg.breachMonitoringAvailable ? 'The server periodically checks your account email against Have I Been Pwned and alerts you. Only your account email is checked.' : 'Not available: this server has no HIBP_API_KEY configured.', !!prefs.breachMonitoring, (c) => saveAccount({ prefs: { breachMonitoring: c } })),
        h('p', { class: 'hint' }, 'Vybrium has no analytics or trackers. The server stores your email address, encrypted vault data, and sign-in activity (IP addresses, device names) for security history. It cannot read your vault.')),
      h('div', { class: 'card' }, h('h2', {}, 'Danger zone'), h('p', { class: 'muted' }, 'Deleting your account removes all data from the server.'), h('button', { class: 'danger', onclick: deleteAccount }, icon('trash'), 'Delete account')));
  }
  draw();
  return root;
}
