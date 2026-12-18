import { h, icon, logoMark, field, strengthBar, copyText, downloadFile, modal, fill } from '../ui.js';
import { registerFlow, recoverWithKeyFlow, resetAndWipeFlow } from '/shared/flows.js';
import { estimateStrength } from '/shared/strength.js';

const MIN_LEN = 12;

function screen(title, ...body) {
  return h('div', { class: 'auth' }, h('div', { class: 'auth-brand' }, logoMark(28), 'Vybrium'), h('div', { class: 'panel card' }, h('h1', {}, title), ...body), h('div', { class: 'auth-foot' }, 'Your digital identity. Fortified.'));
}
const msg = (kind = '') => h('div', { class: `notice ${kind}`, role: 'alert', hidden: true });
function show(box, text, kind = 'danger') { box.className = `notice ${kind}`; box.textContent = text; box.hidden = !text; }
function busy(btn, on, label) { btn.disabled = on; if (label) btn.lastChild.textContent = on ? 'Working...' : label; }

export function login(app) {
  const email = h('input', { type: 'email', autocomplete: 'username', required: true, autofocus: true, value: app.session?.email || '' });
  const pw = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  const err = msg();
  const btn = h('button', { class: 'primary', type: 'submit' }, icon('unlock'), 'Sign in');
  const form = h('form', {
    onsubmit: async (e) => {
      e.preventDefault();
      show(err, '');
      busy(btn, true, 'Sign in');
      try {
        await app.login(email.value.trim(), pw.value);
        history.replaceState(null, '', '#/dashboard');
        app.route();
      } catch (ex) {
        show(err, ex.code === 'invalid_credentials' ? 'Incorrect email or master password.' : ex.offline ? 'Cannot reach the server. Check your connection.' : ex.message, ex.code === 'device_approval_required' ? 'warn' : 'danger');
      } finally { busy(btn, false, 'Sign in'); pw.value = ''; }
    },
  },
  err, field('Email', email), field('Master password', pw), btn);
  return screen('Sign in to Vybrium',
    h('p', { class: 'muted' }, 'Your master password never leaves this device. It unlocks your vault locally.'),
    form,
    h('div', { class: 'row between', style: { marginTop: '1rem' } }, h('a', { href: '#/forgot' }, 'Forgot master password?'), app.cfg.registrationOpen !== false && h('a', { href: '#/register' }, 'Create account')));
}

export function unlock(app) {
  const pw = h('input', { type: 'password', autocomplete: 'current-password', autofocus: true, required: true });
  const err = msg();
  const btn = h('button', { class: 'primary', type: 'submit' }, icon('unlock'), 'Unlock');
  const form = h('form', {
    onsubmit: async (e) => {
      e.preventDefault();
      show(err, '');
      busy(btn, true, 'Unlock');
      try {
        await app.unlock(pw.value);
        app.route();
      } catch (ex) { show(err, ex.message); } finally { busy(btn, false, 'Unlock'); pw.value = ''; }
    },
  }, err, field('Master password', pw), btn);
  return screen('Vault locked',
    h('p', { class: 'muted' }, `Signed in as ${app.session.email}. Enter your master password to unlock the vault (works offline).`),
    form,
    h('div', { class: 'row between', style: { marginTop: '1rem' } }, h('span', {}), h('a', { href: '#/login', onclick: (e) => { e.preventDefault(); app.logout(); } }, 'Sign out of this device')));
}

export function showRecoveryKey(recoveryKey, email) {
  return modal({
    title: 'Save your recovery key',
    dismissible: false,
    wide: true,
    render: (close) => {
      const confirm = h('input', { type: 'checkbox' });
      const go = h('button', { class: 'primary', disabled: true, onclick: () => close(true) }, 'Continue');
      confirm.addEventListener('change', () => { go.disabled = !confirm.checked; });
      return h('div', { class: 'modal-body' },
        h('div', { class: 'notice warn' }, 'This key is the ONLY way to recover your vault if you forget your master password. Vybrium cannot reset it for you, and it will not be shown again.'),
        h('div', { class: 'recovery' }, recoveryKey),
        h('div', { class: 'row', style: { margin: '.8rem 0' } },
          h('button', { onclick: () => copyText(recoveryKey, { label: 'Recovery key copied', clearAfterSec: 60 }) }, icon('copy'), 'Copy'),
          h('button', { onclick: () => downloadFile(`vybrium-recovery-key-${email}.txt`, `Vybrium recovery key for ${email}\n\n${recoveryKey}\n\nKeep this file offline and private. Anyone with this key and access to your email can decrypt your vault.\n`, 'text/plain') }, icon('download'), 'Download'),
          h('button', { onclick: () => window.print() }, 'Print')),
        h('label', { class: 'check' }, confirm, 'I stored my recovery key somewhere safe (not only on this computer).'),
        h('div', { class: 'row end' }, go));
    },
  });
}

export function register(app) {
  if (app.cfg.registrationOpen === false) return screen('Registration closed', h('p', {}, 'This server is not accepting new accounts.'), h('a', { href: '#/login' }, 'Back to sign in'));
  const name = h('input', { type: 'text', autocomplete: 'name', maxlength: 80 });
  const email = h('input', { type: 'email', autocomplete: 'username', required: true, autofocus: true });
  const pw = h('input', { type: 'password', autocomplete: 'new-password', required: true });
  const pw2 = h('input', { type: 'password', autocomplete: 'new-password', required: true });
  const ack = h('input', { type: 'checkbox', required: true });
  const meter = h('div');
  const err = msg();
  const btn = h('button', { class: 'primary', type: 'submit' }, icon('shield'), 'Create account');
  pw.addEventListener('input', () => { fill(meter, pw.value ? strengthBar(estimateStrength(pw.value, [email.value, name.value])) : ''); });
  const form = h('form', {
    onsubmit: async (e) => {
      e.preventDefault();
      show(err, '');
      if (pw.value.length < MIN_LEN) return show(err, `Use at least ${MIN_LEN} characters. A long passphrase of several random words is best.`);
      if (estimateStrength(pw.value, [email.value, name.value]).score < 2) return show(err, 'That master password is too easy to guess. Add more random words or characters.');
      if (pw.value !== pw2.value) return show(err, 'The passwords do not match.');
      busy(btn, true, 'Create account');
      try {
        const em = email.value.trim();
        const res = await registerFlow(app.api, { email: em, password: pw.value, displayName: name.value.trim() });
        await showRecoveryKey(res.recoveryKey, em);
        if (res.verificationRequired) {
          app.toast('Account created. Check your email to verify your address, then sign in.', 'success', 8000);
          location.hash = '#/login';
        } else {
          await app.login(em, pw.value);
          history.replaceState(null, '', '#/dashboard');
          app.route();
        }
      } catch (ex) { show(err, ex.code === 'email_taken' ? 'An account with this email already exists.' : ex.message); } finally { busy(btn, false, 'Create account'); }
    },
  }, err,
  field('Display name (optional)', name), field('Email', email),
  field('Master password', pw, `At least ${MIN_LEN} characters. This password encrypts your vault; Vybrium cannot reset or recover it.`), meter,
  field('Confirm master password', pw2),
  h('label', { class: 'check' }, ack, 'I understand that if I forget my master password and lose my recovery key, my vault cannot be recovered.'),
  btn);
  return screen('Create your Vybrium account', form, h('p', { style: { marginTop: '1rem' } }, h('a', { href: '#/login' }, 'Already have an account? Sign in')));
}

export function verify(app, params) {
  const out = h('div', { class: 'notice' }, 'Verifying your email address...');
  (async () => {
    try {
      await app.api.verifyEmail(params.token || '');
      out.className = 'notice ok';
      out.textContent = 'Email verified. You can now sign in.';
    } catch (e) { out.className = 'notice danger'; out.textContent = e.message; }
  })();
  return screen('Email verification', out, h('a', { href: '#/login' }, 'Go to sign in'));
}

export function approveDevice(app, params) {
  const out = h('div', { class: 'notice' }, 'Approving device...');
  (async () => {
    try {
      await app.api.approveDeviceByToken(params.token || '');
      out.className = 'notice ok';
      out.textContent = 'Device approved. Return to that device and sign in again.';
    } catch (e) { out.className = 'notice danger'; out.textContent = e.message; }
  })();
  return screen('Approve new device', out, h('a', { href: '#/login' }, 'Go to sign in'));
}

export function forgot(app) {
  const email = h('input', { type: 'email', required: true, autofocus: true });
  const out = msg();
  const btn = h('button', { class: 'primary', type: 'submit' }, 'Send reset link');
  const form = h('form', {
    onsubmit: async (e) => {
      e.preventDefault();
      busy(btn, true, 'Send reset link');
      try {
        await app.api.forgotPassword(email.value.trim());
        show(out, 'If an account exists for that address, a reset link is on its way. It is valid for one hour.', 'ok');
      } catch (ex) { show(out, ex.message); } finally { busy(btn, false, 'Send reset link'); }
    },
  }, out, field('Account email', email), btn);
  return screen('Reset master password',
    h('div', { class: 'notice warn' }, 'Vybrium cannot read your vault. With your recovery key the vault is preserved; without it, resetting erases all synced vault data.'),
    form, h('p', { style: { marginTop: '1rem' } }, h('a', { href: '#/login' }, 'Back to sign in')));
}

export function reset(app, params) {
  const token = params.token || '';
  const body = h('div', {}, h('p', { class: 'muted' }, 'Checking link...'));
  const panel = screen('Choose a new master password', body);
  (async () => {
    let mat;
    try { mat = await app.api.recoveryMaterial(token); } catch (e) { fill(body, h('div', { class: 'notice danger' }, e.message), h('a', { href: '#/forgot' }, 'Request a new link')); return; }
    const email = mat.email;
    const key = h('input', { type: 'text', autocomplete: 'off', spellcheck: 'false', placeholder: 'XXXX-XXXX-XXXX-...', class: 'mono' });
    const pw = h('input', { type: 'password', autocomplete: 'new-password', required: true });
    const pw2 = h('input', { type: 'password', autocomplete: 'new-password', required: true });
    const meter = h('div');
    const wipe = h('input', { type: 'checkbox' });
    const err = msg();
    const btn = h('button', { class: 'primary', type: 'submit' }, 'Reset password');
    pw.addEventListener('input', () => fill(meter, pw.value ? strengthBar(estimateStrength(pw.value, [email])) : ''));
    const form = h('form', {
      onsubmit: async (e) => {
        e.preventDefault();
        show(err, '');
        if (pw.value.length < MIN_LEN) return show(err, `Use at least ${MIN_LEN} characters.`);
        if (pw.value !== pw2.value) return show(err, 'The passwords do not match.');
        const useKey = key.value.trim().length > 0;
        if (!useKey && !wipe.checked) return show(err, 'Enter your recovery key, or confirm that you want to erase your vault.');
        busy(btn, true, 'Reset password');
        try {
          if (useKey) {
            await recoverWithKeyFlow(app.api, { token, email, recoveryKey: key.value, newPassword: pw.value });
            app.toast('Master password reset. Your vault was preserved.', 'success', 7000);
          } else {
            const { recoveryKey } = await resetAndWipeFlow(app.api, { token, email, newPassword: pw.value });
            await showRecoveryKey(recoveryKey, email);
            app.toast('Master password reset. Your old vault data was erased.', 'info', 7000);
          }
          location.hash = '#/login';
        } catch (ex) { show(err, ex.code === 'invalid_recovery_key' ? 'That recovery key does not match this account.' : ex.message); } finally { busy(btn, false, 'Reset password'); }
      },
    }, err,
    h('p', { class: 'muted' }, `Account: ${email}`),
    field('Recovery key', key, 'Recommended. Keeps all your vault data.'),
    field('New master password', pw), meter, field('Confirm new master password', pw2),
    h('div', { class: 'notice warn' }, 'No recovery key? You can still regain access, but ALL passwords, authenticator entries and other vault data stored on the server will be permanently erased.'),
    h('label', { class: 'check' }, wipe, 'I have no recovery key and accept erasing my vault.'),
    btn);
    fill(body, form);
  })();
  return panel;
}
