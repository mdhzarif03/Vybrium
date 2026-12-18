// Mail transports: "console" (logs the message; default for development / first run) and "smtp" (needs the optional `nodemailer` package).
export function createMailer(cfg, log = console) {
  const sent = []; // in-memory ring buffer, used by tests and by the console transport
  let smtp = null;

  async function getSmtp() {
    if (smtp) return smtp;
    let nodemailer;
    try {
      nodemailer = (await import('nodemailer')).default;
    } catch {
      throw new Error('MAIL_TRANSPORT=smtp requires the optional "nodemailer" package: npm install nodemailer');
    }
    smtp = nodemailer.createTransport(cfg.smtpUrl);
    return smtp;
  }

  return {
    sent,
    async send({ to, subject, text }) {
      sent.push({ to, subject, text, at: Date.now() });
      if (sent.length > 100) sent.shift();
      if (cfg.mailTransport === 'smtp') {
        try {
          await (await getSmtp()).sendMail({ from: cfg.mailFrom, to, subject, text });
        } catch (e) {
          log.error('[mail] failed to send to', to, '-', e.message);
        }
      } else if (cfg.mailTransport === 'console') {
        log.log(`\n[mail:console] To: ${to}\n[mail:console] Subject: ${subject}\n${text.split('\n').map((l) => '[mail:console] ' + l).join('\n')}\n`);
      }
    },
  };
}

const sign = '\n\n- Vybrium\nIf you did not expect this message you can ignore it.';

export const templates = {
  verify: (url) => ({ subject: 'Verify your Vybrium email address', text: `Welcome to Vybrium.\n\nConfirm your email address by opening this link (valid for 24 hours):\n${url}${sign}` }),
  reset: (url) => ({ subject: 'Reset your Vybrium master password', text: `A master password reset was requested for your account.\n\nOpen this link within 1 hour to continue:\n${url}\n\nImportant: Vybrium cannot read your vault. Without your recovery key, resetting the password permanently erases your vault data.\nIf you did not request this, ignore this message; your password has not changed.` }),
  newDevice: ({ name, ip, when }) => ({ subject: 'New device signed in to your Vybrium account', text: `A new device signed in to your account.\n\nDevice: ${name}\nIP address: ${ip || 'unknown'}\nTime: ${when}\n\nIf this was not you, change your master password and remove the device under Devices.${sign}` }),
  approveDevice: ({ name, ip, url }) => ({ subject: 'Approve a new Vybrium device', text: `A sign-in from a new device is waiting for approval.\n\nDevice: ${name}\nIP address: ${ip || 'unknown'}\n\nTo approve it, open:\n${url}\n\nIf this was not you, do not approve it and change your master password.${sign}` }),
  passwordChanged: () => ({ subject: 'Your Vybrium master password was changed', text: `The master password for your Vybrium account was changed and all other sessions were signed out.\n\nIf this was not you, use the recovery flow immediately.${sign}` }),
  breach: ({ email, breaches }) => ({ subject: 'Vybrium security alert: your email appears in a data breach', text: `${email} was found in: ${breaches.join(', ')}.\n\nChange the passwords of the affected services and enable two-factor authentication.${sign}` }),
};
