import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as C from '../shared/crypto.js';
import { base32Encode, base32Decode, generateTOTP, parseOtpauth, buildOtpauth, secondsRemaining } from '../shared/totp.js';
import { generatePassword, generatePassphrase, randomInt, passwordEntropyBits } from '../shared/generator.js';
import { estimateStrength } from '../shared/strength.js';
import { matchUrl, registrableDomain, findMatches } from '../shared/urlmatch.js';
import { analyzeVault } from '../shared/security-analysis.js';
import { buildIdentityGraph } from '../shared/identity-graph.js';
import { Vault, MemoryStorage } from '../shared/vault.js';

const ascii = (s) => new TextEncoder().encode(s);

test('TOTP matches RFC 6238 test vectors (SHA1/SHA256/SHA512)', async () => {
  const s1 = base32Encode(ascii('12345678901234567890'));
  const s256 = base32Encode(ascii('12345678901234567890123456789012'));
  const s512 = base32Encode(ascii('1234567890123456789012345678901234567890123456789012345678901234'));
  const t = (sec) => sec * 1000;
  assert.equal(await generateTOTP({ secret: s1, digits: 8 }, t(59)), '94287082');
  assert.equal(await generateTOTP({ secret: s1, digits: 8 }, t(1111111109)), '07081804');
  assert.equal(await generateTOTP({ secret: s1, digits: 8 }, t(1234567890)), '89005924');
  assert.equal(await generateTOTP({ secret: s1, digits: 8 }, t(20000000000)), '65353130');
  assert.equal(await generateTOTP({ secret: s256, digits: 8, algorithm: 'SHA256' }, t(59)), '46119246');
  assert.equal(await generateTOTP({ secret: s512, digits: 8, algorithm: 'SHA512' }, t(59)), '90693936');
  assert.equal(secondsRemaining({ period: 30 }, t(59)), 1);
  assert.deepEqual([...base32Decode(s1)], [...ascii('12345678901234567890')]);
});

test('otpauth URI parse/build round-trips and validates', () => {
  const p = parseOtpauth('otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=6&period=30');
  assert.equal(p.issuer, 'Example');
  assert.equal(p.account, 'alice@example.com');
  assert.equal(parseOtpauth(buildOtpauth(p)).secret, 'JBSWY3DPEHPK3PXP');
  assert.throws(() => parseOtpauth('otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP'));
  assert.throws(() => parseOtpauth('otpauth://totp/x?secret=!!!'));
  assert.throws(() => parseOtpauth('https://example.com'));
});

test('crypto: account material, wrap/unwrap, record encryption, tamper and AAD binding', async () => {
  const mat = await C.createAccountMaterial('correct horse battery', 'Alice@Example.com', 1000);
  const { wrapKey, authHash } = await C.deriveMasterKeys('correct horse battery', 'alice@example.com', 1000);
  assert.equal(authHash, mat.body.authHash, 'email is case-insensitive');
  const vk = await C.unwrapVaultKey(wrapKey, mat.body.protectedVaultKey);
  assert.deepEqual([...vk], [...mat.vaultKeyBytes]);
  const wrong = await C.deriveMasterKeys('wrong password', 'alice@example.com', 1000);
  await assert.rejects(C.unwrapVaultKey(wrong.wrapKey, mat.body.protectedVaultKey));
  assert.notEqual(wrong.authHash, authHash);

  // recovery key unwraps the same vault key
  const rk = await C.deriveRecoveryKeys(C.parseRecoveryKey(mat.recoveryKey));
  assert.deepEqual([...(await C.unwrapVaultKey(rk.wrapKey, mat.body.recoveryProtectedVaultKey))], [...mat.vaultKeyBytes]);
  assert.equal(rk.authHash, mat.body.recoveryAuthHash);
  assert.match(mat.recoveryKey, /^([0-9A-Z]{4}-){12}[0-9A-Z]{4}$/);
  assert.throws(() => C.parseRecoveryKey('too-short'));

  const key = await C.importVaultKey(vk);
  const blob = await C.encryptRecord(key, 'item-1', { password: 's3cret' });
  assert.ok(!blob.includes('s3cret'));
  assert.deepEqual(await C.decryptRecord(key, 'item-1', blob), { password: 's3cret' });
  await assert.rejects(C.decryptRecord(key, 'item-2', blob), 'ciphertext is bound to its item id');
  const parts = blob.split('.');
  const flipped = `${parts[0]}.${parts[1]}.${C.toB64(Uint8Array.from(C.fromB64(parts[2]), (b, i) => (i === 0 ? b ^ 1 : b)))}`;
  await assert.rejects(C.decryptRecord(key, 'item-1', flipped), 'tampering is detected');
  assert.notEqual(await C.encryptRecord(key, 'item-1', { a: 1 }), await C.encryptRecord(key, 'item-1', { a: 1 }), 'fresh IV each time');
});

test('crypto: recovery key encoding round trip over many random keys', () => {
  for (let i = 0; i < 50; i++) {
    const k = C.generateRecoveryKey();
    assert.deepEqual([...C.parseRecoveryKey(k.display)], [...k.bytes]);
    assert.deepEqual([...C.parseRecoveryKey(k.display.toLowerCase().replaceAll('-', ' '))], [...k.bytes]);
  }
});

test('sha1 (HIBP) helper', async () => {
  assert.equal(await C.sha1HexUpper('password'), '5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8');
});

test('generator: options respected, uniform ints, passphrases', () => {
  for (let i = 0; i < 200; i++) {
    const p = generatePassword({ length: 16 });
    assert.equal(p.length, 16);
    assert.match(p, /[a-z]/); assert.match(p, /[A-Z]/); assert.match(p, /[0-9]/); assert.match(p, /[^A-Za-z0-9]/);
  }
  assert.match(generatePassword({ length: 40, symbols: false, numbers: false, uppercase: false }), /^[a-z]{40}$/);
  assert.doesNotMatch(generatePassword({ length: 200, excludeAmbiguous: true }), /[Il1O0o|]/);
  assert.throws(() => generatePassword({ uppercase: false, lowercase: false, numbers: false, symbols: false }));
  const counts = new Array(6).fill(0);
  for (let i = 0; i < 12000; i++) counts[randomInt(6)]++;
  for (const c of counts) assert.ok(c > 1700 && c < 2300, `distribution looks uniform: ${counts}`);
  const pp = generatePassphrase({ words: 6, separator: ' ', capitalize: true, includeNumber: true });
  assert.equal(pp.split(' ').length, 6);
  assert.ok(passwordEntropyBits({ length: 20 }) > 120);
  assert.notEqual(generatePassword(), generatePassword());
});

test('strength estimator ranks obvious cases sensibly', () => {
  assert.equal(estimateStrength('password').score, 0);
  assert.equal(estimateStrength('P@ssw0rd').score, 0);
  assert.ok(estimateStrength('abc12345').score <= 1);
  assert.ok(estimateStrength('qwertyuiop').score <= 1);
  assert.ok(estimateStrength('aaaaaaaaaaaa').score <= 1);
  assert.ok(estimateStrength('Tr0ub4dor&3').score <= 3);
  assert.ok(estimateStrength(generatePassword({ length: 20 })).score >= 3);
  assert.ok(estimateStrength(generatePassphrase({ words: 5 })).score >= 3);
  assert.ok(estimateStrength('alice1990!x', ['alice@example.com']).warnings.some((w) => /related/.test(w)));
});

test('URL matching is domain-aware and refuses downgrade', () => {
  assert.equal(registrableDomain('login.example.co.uk'), 'example.co.uk');
  assert.equal(registrableDomain('a.b.example.com'), 'example.com');
  assert.equal(registrableDomain('shop.example.com.bd'), 'example.com.bd');
  assert.equal(matchUrl('https://example.com/login', 'https://example.com/x'), 'exact');
  assert.equal(matchUrl('example.com', 'https://accounts.example.com'), 'domain');
  assert.equal(matchUrl('https://example.com', 'https://example.com.evil.io'), null);
  assert.equal(matchUrl('https://example.com', 'https://notexample.com'), null);
  assert.equal(matchUrl('https://example.com', 'http://example.com'), null, 'https credential must not fill on http');
  assert.equal(matchUrl('http://localhost:3000', 'http://localhost:3000/a'), 'exact');
  assert.equal(matchUrl('https://10.0.0.1', 'https://10.0.0.2'), null);
  const m = findMatches([{ id: 1, urls: ['https://a.example.com'] }, { id: 2, urls: ['https://b.example.com'] }, { id: 3, urls: ['https://other.org'] }], 'https://a.example.com/login');
  assert.deepEqual(m.map((x) => [x.login.id, x.match]), [[1, 'exact'], [2, 'domain']]);
});

test('security analysis: weak, reused, duplicate, old, breached, score', () => {
  const now = Date.parse('2026-12-15T00:00:00Z');
  const old = '2025-01-01T00:00:00Z';
  const logins = [
    { id: 'a', name: 'A', urls: ['https://a.com'], username: 'u', password: 'password123', updatedAt: old },
    { id: 'b', name: 'B', urls: ['https://b.com'], username: 'u', password: 'Zk9#mQ2$vL7!xR4w', updatedAt: '2026-12-01T00:00:00Z' },
    { id: 'c', name: 'C', urls: ['https://c.com'], username: 'u', password: 'Zk9#mQ2$vL7!xR4w', updatedAt: '2026-12-01T00:00:00Z' },
    { id: 'd', name: 'D', urls: ['https://a.com/login'], username: 'u', password: 'Unique#Pass-9482xY', updatedAt: '2026-12-01T00:00:00Z' },
    { id: 'e', name: 'E', urls: ['http://e.com'], username: 'x', password: 'Another#Strong-7391Qz', updatedAt: '2026-12-01T00:00:00Z' },
  ];
  const r = analyzeVault(logins, { now, breached: new Map([['e', 12]]) });
  assert.deepEqual(r.weak, ['a']);
  assert.deepEqual(r.reusedGroups, [['b', 'c']]);
  assert.deepEqual(r.duplicateGroups, [['a', 'd']]);
  assert.deepEqual(r.old, ['a']);
  assert.deepEqual(r.breached, ['e']);
  assert.equal(r.recommendations[0].id, 'breached', 'critical first');
  assert.ok(r.score < 80 && r.score >= 0);
  assert.equal(analyzeVault([{ id: 'x', urls: ['https://x.com'], password: 'Zk9#mQ2$vL7!xR4wNp', updatedAt: '2026-12-10T00:00:00Z' }], { now }).score, 100);
});

test('identity graph: dependencies, single points of failure, cycles', () => {
  const logins = [
    { id: 'gmail', name: 'Gmail', urls: ['https://mail.google.com'], email: 'me@gmail.com', username: 'me@gmail.com', category: 'Email' },
    { id: 'bank', name: 'Bank', urls: ['https://bank.com'], email: 'me@gmail.com', recoveryPhone: '+8801700000000' },
    { id: 'shop', name: 'Shop', urls: ['https://shop.com'], email: 'me@gmail.com' },
    { id: 'social', name: 'Social', urls: ['https://social.com'], email: 'me@gmail.com', recoveryEmail: 'backup@proton.me' },
    { id: 'proton', name: 'Proton', urls: ['https://proton.me'], email: 'backup@proton.me', recoveryAccountIds: ['gmail'] },
    { id: 'lonely', name: 'Lonely', urls: ['https://lonely.com'] },
  ];
  const g = buildIdentityGraph(logins, { weakIds: new Set(['gmail']) });
  const node = (id) => g.nodes.find((n) => n.id === id);
  assert.equal(node('email:me@gmail.com').dependents, 3, 'bank, shop and social sign in with it');
  assert.equal(node('account:gmail').dependents, 4, 'mailbox account also carries accounts that use it as a recovery account');
  assert.ok(g.stats.spof.includes('account:gmail'));
  assert.equal(node('account:gmail').risk, 'high', 'weak SPOF is high risk');
  assert.ok(g.stats.isolated.includes('account:lonely'));
  assert.ok(g.edges.some((e) => e.type === 'recovery_phone'));
  const cyc = buildIdentityGraph([
    { id: 'x', name: 'X', urls: ['https://x.com'], recoveryAccountIds: ['y'] },
    { id: 'y', name: 'Y', urls: ['https://y.com'], recoveryAccountIds: ['x'] },
  ]);
  assert.equal(cyc.stats.cycles.length, 1);
});

test('vault (offline): CRUD, tombstones, persistence is ciphertext only, password history', async () => {
  const storage = new MemoryStorage();
  const key = C.generateVaultKeyBytes();
  const v = new Vault({ storage });
  await v.unlock(key);
  const a = await v.save('login', { name: 'Site', urls: ['https://site.com'], username: 'me', password: 'first-secret-pw' });
  await v.save('login', { ...a, password: 'second-secret-pw' }, a.id);
  const cur = v.get(a.id);
  assert.equal(cur.passwordHistory.length, 1);
  assert.equal(cur.passwordHistory[0].password, 'first-secret-pw');
  const raw = JSON.stringify(await storage.allRecords());
  assert.ok(!raw.includes('second-secret-pw') && !raw.includes('site.com'), 'storage contains no plaintext');
  v.lock();
  assert.equal(v.all().length, 0);
  const v2 = new Vault({ storage });
  await v2.unlock(key);
  assert.equal(v2.get(a.id).password, 'second-secret-pw');
  const v3 = new Vault({ storage });
  await v3.unlock(C.generateVaultKeyBytes());
  assert.equal(v3.all().length, 0);
  assert.equal(v3.undecryptable.size, 1, 'records that cannot be decrypted are reported, not crashed on');
  await v2.remove(a.id);
  assert.equal(v2.get(a.id), undefined);
});
