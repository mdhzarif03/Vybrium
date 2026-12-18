// Heuristic password strength estimator. It is intentionally simple and dependency-free:
// entropy from character classes, discounted for repeats, sequences, keyboard walks,
// common passwords/words and personal info. It is NOT a replacement for zxcvbn-style
// pattern matching; treat the result as guidance.

const COMMON = new Set(`password 123456 12345678 123456789 1234567890 qwerty qwerty123 abc123 111111 123123 password1 password123
iloveyou admin welcome login letmein monkey dragon football baseball master sunshine princess shadow superman michael
trustno1 whatever starwars passw0rd p@ssw0rd p@ssword zaq12wsx 1q2w3e4r 1qaz2wsx qazwsx 654321 666666 121212 000000
123321 7777777 987654321 hello hello123 freedom flower hottie lovely jordan harley ranger jennifer hunter buster soccer
killer george asshole computer michelle jessica pepper zxcvbn zxcvbnm asdfgh asdfghjkl qwertyuiop changeme secret
default guest root toor test test123 temp temp123 summer winter spring autumn batman cookie chocolate internet
mustang access tigger charlie thomas hockey ginger joshua maggie 1234 12345 123456a a123456 aa123456 abcd1234 abc12345
bangladesh dhaka facebook google youtube instagram twitter whatsapp samsung iphone nokia liverpool arsenal chelsea
barcelona madrid cricket password! welcome1 welcome123 admin123 admin@123 letmein123 iloveyou1 qwe123 q1w2e3r4
passwd pass1234 pass123 abcdefg abcdefgh 11111111 00000000 88888888 12341234 1234qwer 9999999999 5201314`.split(/\s+/));

const ROWS = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm', '1234567890'];
const LEET = { '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's', '!': 'i' };
const deleet = (s) => s.replace(/[013457@$!]/g, (c) => LEET[c]);

function sequenceMask(pw) {
  const lower = pw.toLowerCase();
  const mask = new Array(pw.length).fill(false);
  const mark = (i, j) => { for (let k = i; k < j; k++) mask[k] = true; };
  // ascending/descending runs of char codes (abc, 321)
  for (const step of [1, -1]) {
    let start = 0;
    for (let i = 1; i <= lower.length; i++) {
      if (i < lower.length && lower.charCodeAt(i) - lower.charCodeAt(i - 1) === step) continue;
      if (i - start >= 3) mark(start, i);
      start = i;
    }
  }
  // keyboard rows (qwe, asd, ...)
  for (const row of ROWS) {
    for (const r of [row, [...row].reverse().join('')]) {
      for (let len = 3; len <= r.length; len++) {
        for (let s = 0; s + len <= r.length; s++) {
          const seg = r.slice(s, s + len);
          let from = 0;
          let at;
          while ((at = lower.indexOf(seg, from)) >= 0) {
            mark(at, at + len);
            from = at + 1;
          }
        }
      }
    }
  }
  return mask;
}

export const STRENGTH_LABELS = ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'];

export function estimateStrength(password, userInputs = []) {
  const pw = String(password || '');
  if (!pw) return { score: 0, bits: 0, label: STRENGTH_LABELS[0], warnings: ['Password is empty'] };
  const warnings = [];
  const lower = pw.toLowerCase();

  if (COMMON.has(lower) || COMMON.has(deleet(lower))) {
    return { score: 0, bits: 10, label: STRENGTH_LABELS[0], warnings: ['This is one of the most commonly used passwords'] };
  }

  let charset = 0;
  if (/[a-z]/.test(pw)) charset += 26;
  if (/[A-Z]/.test(pw)) charset += 26;
  if (/[0-9]/.test(pw)) charset += 10;
  if (/[ -/:-@[-`{-~]/.test(pw)) charset += 33;
  if (/[^\x00-\x7f]/.test(pw)) charset += 100;
  charset = Math.max(charset, 10);

  // Effective length: repeats and sequences contribute little.
  const seq = sequenceMask(pw);
  let eff = 0;
  const seen = new Map();
  [...pw].forEach((ch, i) => {
    const c = (seen.get(ch) || 0) + 1;
    seen.set(ch, c);
    let w = 1;
    if (c > 1) w = c > 2 ? 0.1 : 0.4;
    if (seq[i]) w = Math.min(w, 0.25);
    eff += w;
  });
  if (seq.filter(Boolean).length >= 3) warnings.push('Contains sequences such as abc, 123 or qwerty');
  if (eff < pw.length * 0.6) warnings.push('Contains many repeated characters');

  let bits = eff * Math.log2(charset);

  // Dictionary-ish words and personal info
  const plain = deleet(lower).replace(/[^a-z]/g, '');
  for (const w of COMMON) {
    if (w.length >= 5 && /^[a-z]+$/.test(w) && plain.includes(w)) {
      bits -= 14;
      warnings.push('Contains a common word or password');
      break;
    }
  }
  for (const raw of userInputs) {
    const t = String(raw || '').toLowerCase().split(/[@.\s_-]+/).filter((x) => x.length >= 4);
    if (t.some((x) => lower.includes(x))) {
      bits -= 20;
      warnings.push('Contains information related to the account (name, email or site)');
      break;
    }
  }
  if (/^[0-9]+$/.test(pw)) warnings.push('Digits only');
  if (pw.length < 8) warnings.push('Shorter than 8 characters');
  else if (pw.length < 12) warnings.push('Shorter than 12 characters');
  bits = Math.max(0, Math.round(bits));

  let score = bits < 28 ? 0 : bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  if (pw.length < 8) score = Math.min(score, 1);
  return { score, bits, label: STRENGTH_LABELS[score], warnings };
}
export const isWeak = (result) => result.score <= 1;
