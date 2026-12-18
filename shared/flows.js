// Account flows that combine key derivation with API calls. The server never receives the
// master password, the vault key or the recovery key; only derived auth values and wrapped keys.
import {
  KDF_DEFAULT_ITERATIONS, createAccountMaterial, deriveMasterKeys, unwrapVaultKey, wrapVaultKey,
  generateRecoveryKey, deriveRecoveryKeys, parseRecoveryKey, importVaultKey, decryptRecord, randomId,
} from './crypto.js';

export async function registerFlow(api, { email, password, displayName }, iterations) {
  const cfg = await api.config();
  const it = iterations || Math.max(cfg.defaultKdfIterations || KDF_DEFAULT_ITERATIONS, cfg.minKdfIterations || 0);
  const mat = await createAccountMaterial(password, email, it);
  const res = await api.register({ ...mat.body, displayName });
  return { ...res, recoveryKey: mat.recoveryKey, vaultKeyBytes: mat.vaultKeyBytes };
}

export async function loginFlow(api, { email, password, device }) {
  const { kdfIterations } = await api.prelogin(email);
  const { authHash, wrapKey } = await deriveMasterKeys(password, email, kdfIterations);
  const res = await api.login({ email, authHash, device });
  const vaultKeyBytes = await unwrapVaultKey(wrapKey, res.protectedVaultKey);
  return { ...res, vaultKeyBytes, authHash, kdfIterations };
}

/** Local unlock: re-derive and unwrap the stored wrapped key. Throws if the password is wrong. */
export async function unlockFlow({ email, password, kdfIterations, protectedVaultKey }) {
  const { wrapKey, authHash } = await deriveMasterKeys(password, email, kdfIterations);
  try {
    return { vaultKeyBytes: await unwrapVaultKey(wrapKey, protectedVaultKey), authHash };
  } catch {
    throw new Error('Incorrect master password');
  }
}

export async function changePasswordFlow(api, { email, currentPassword, newPassword, vaultKeyBytes, kdfIterations }) {
  const cur = await deriveMasterKeys(currentPassword, email, kdfIterations);
  const cfg = await api.config();
  const newIt = Math.max(cfg.defaultKdfIterations || KDF_DEFAULT_ITERATIONS, kdfIterations);
  const next = await deriveMasterKeys(newPassword, email, newIt);
  const protectedVaultKey = await wrapVaultKey(next.wrapKey, vaultKeyBytes);
  await api.changePassword({ currentAuthHash: cur.authHash, newAuthHash: next.authHash, newKdfIterations: newIt, newProtectedVaultKey: protectedVaultKey });
  return { protectedVaultKey, kdfIterations: newIt };
}

/** Generate a fresh recovery key and re-wrap the vault key with it. Returns the new key to show the user once. */
export async function rotateRecoveryFlow(api, { email, password, kdfIterations, vaultKeyBytes }) {
  const cur = await deriveMasterKeys(password, email, kdfIterations);
  const rec = generateRecoveryKey();
  const rk = await deriveRecoveryKeys(rec.bytes);
  await api.rotateRecovery({ authHash: cur.authHash, recoveryProtectedVaultKey: await wrapVaultKey(rk.wrapKey, vaultKeyBytes), recoveryAuthHash: rk.authHash });
  return rec.display;
}

/** Forgot-password completion WITH the recovery key: the vault is preserved. */
export async function recoverWithKeyFlow(api, { token, email, recoveryKey, newPassword }) {
  const mat = await api.recoveryMaterial(token);
  const rk = await deriveRecoveryKeys(parseRecoveryKey(recoveryKey));
  let vaultKeyBytes;
  try {
    vaultKeyBytes = await unwrapVaultKey(rk.wrapKey, mat.recoveryProtectedVaultKey);
  } catch {
    throw new Error('That recovery key does not match this account');
  }
  const next = await deriveMasterKeys(newPassword, email, mat.kdfIterations);
  await api.resetPassword({
    token, mode: 'recover', recoveryAuthHash: rk.authHash,
    newAuthHash: next.authHash, newKdfIterations: mat.kdfIterations,
    newProtectedVaultKey: await wrapVaultKey(next.wrapKey, vaultKeyBytes),
  });
}

/** Forgot-password completion WITHOUT the recovery key: all vault data is destroyed; a new vault key and recovery key are created. */
export async function resetAndWipeFlow(api, { token, email, newPassword }) {
  const cfg = await api.config();
  const it = Math.max(cfg.defaultKdfIterations || KDF_DEFAULT_ITERATIONS, cfg.minKdfIterations || 0);
  const mat = await createAccountMaterial(newPassword, email, it);
  await api.resetPassword({
    token, mode: 'wipe',
    newAuthHash: mat.body.authHash, newKdfIterations: it, newProtectedVaultKey: mat.body.protectedVaultKey,
    newRecoveryProtectedVaultKey: mat.body.recoveryProtectedVaultKey, newRecoveryAuthHash: mat.body.recoveryAuthHash,
  });
  return { recoveryKey: mat.recoveryKey };
}

// ----- encrypted export / import -----
export function buildEncryptedExport(vault, { email, kdfIterations, protectedVaultKey }) {
  return {
    format: 'vybrium-export-v1',
    createdAt: new Date().toISOString(),
    email, kdfIterations, protectedVaultKey,
    note: 'Encrypted with the master password of the exporting account. Without that password the contents cannot be read.',
    items: vault.exportRecords(),
  };
}
/** Decrypts an export with its original master password and re-saves every record into `vault` (new IDs are not assigned; existing IDs are overwritten). */
export async function importEncryptedExport(vault, file, password) {
  if (file?.format !== 'vybrium-export-v1' || !Array.isArray(file.items)) throw new Error('Not a Vybrium export file');
  const { wrapKey } = await deriveMasterKeys(password, file.email, file.kdfIterations);
  let keyBytes;
  try { keyBytes = await unwrapVaultKey(wrapKey, file.protectedVaultKey); } catch { throw new Error('Incorrect master password for this export'); }
  const srcKey = await importVaultKey(keyBytes);
  let imported = 0;
  for (const rec of file.items) {
    if (rec.kind === 'settings') continue;
    const data = await decryptRecord(srcKey, rec.id, rec.blob);
    await vault.save(rec.kind, data, vault.records.has(rec.id) ? randomId() : rec.id);
    imported++;
  }
  return imported;
}
