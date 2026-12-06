/**
 * Password encryption for exported backups (format: porting/backup-format.ts),
 * shared by the extension and the mobile apps.
 */

import { gcm } from '@noble/ciphers/aes';
import { randomBytes } from '@noble/hashes/utils';
import { base64ToUint8Array, uint8ArrayToBase64 } from '../utils/base64';
import { deriveKey, KEY_LENGTH, newKdfSpec, parseKdfSpec, UnsupportedKdfError } from './kdf';
import type { KdfSpec } from './kdf';
import {
  supportedKdf,
  UnsupportedBackupError,
  type BackupKdf,
  type Pbkdf2BackupKdf,
  type ScryptBackupKdf,
  type SealedBackup,
} from '../porting/backup-format';

const BACKUP_CIPHER = 'AES-256-GCM';
const IV_LENGTH = 12;

/** The password is wrong, or the file was changed or damaged: GCM cannot tell which. */
export class BackupDecryptError extends Error {
  readonly code = 'BACKUP_DECRYPT_FAILED';

  constructor() {
    super('Wrong password or damaged backup.');
    this.name = 'BackupDecryptError';
  }
}

/** How a backup header records the KDF of `spec`. */
function backupKdf(spec: KdfSpec): BackupKdf {
  if (spec.kdf === 'scrypt') {
    return { kdf: 'scrypt', ...spec.params, cipher: BACKUP_CIPHER };
  }
  return {
    kdf: 'PBKDF2',
    hash: 'SHA-256',
    iterations: spec.params.iterations,
    cipher: BACKUP_CIPHER,
  };
}

/**
 * PBKDF2 over the password bytes as typed, as every build before scrypt
 * derived backup keys. Not normalised, or those backups would stop opening.
 */
async function pbkdf2Key(
  password: string,
  salt: Uint8Array,
  kdf: Pbkdf2BackupKdf
): Promise<Uint8Array> {
  const material = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: kdf.hash, salt: new Uint8Array(salt), iterations: kdf.iterations },
    material,
    KEY_LENGTH * 8
  );
  return new Uint8Array(bits);
}

/** scrypt with recorded parameters; ones out of this build's bounds read as a newer backup. */
async function scryptKey(
  password: string,
  salt: string,
  kdf: ScryptBackupKdf
): Promise<Uint8Array> {
  let spec: KdfSpec;
  try {
    spec = parseKdfSpec({ kdf: 'scrypt', params: { N: kdf.N, r: kdf.r, p: kdf.p }, salt });
  } catch (error) {
    if (error instanceof UnsupportedKdfError) {
      throw new UnsupportedBackupError();
    }
    throw error;
  }
  return deriveKey(password, spec);
}

/** Encrypt a backup's JSON under a fresh key from the default KDF. */
export async function encryptBackup(plaintext: string, password: string): Promise<SealedBackup> {
  const spec = newKdfSpec();
  const key = await deriveKey(password, spec);
  try {
    const iv = randomBytes(IV_LENGTH);
    const sealed = gcm(key, iv).encrypt(new TextEncoder().encode(plaintext));
    return {
      ciphertext: uint8ArrayToBase64(sealed),
      iv: uint8ArrayToBase64(iv),
      salt: spec.salt,
      kdf: backupKdf(spec),
    };
  } finally {
    key.fill(0);
  }
}

/**
 * Decrypt what readEnvelope() found in a backup of any supported version, from
 * the extension or from mobile. Throws UnsupportedBackupError for a KDF this
 * build cannot run and BackupDecryptError for a wrong password or a damaged
 * file.
 */
export async function decryptBackup(sealed: SealedBackup, password: string): Promise<string> {
  const kdf = supportedKdf(sealed.kdf);
  if (!kdf) {
    throw new UnsupportedBackupError();
  }

  let iv: Uint8Array;
  let salt: Uint8Array;
  let ciphertext: Uint8Array;
  try {
    iv = base64ToUint8Array(sealed.iv);
    salt = base64ToUint8Array(sealed.salt);
    ciphertext = base64ToUint8Array(sealed.ciphertext);
  } catch {
    throw new BackupDecryptError();
  }
  if (iv.length !== IV_LENGTH) {
    throw new BackupDecryptError();
  }

  const key =
    kdf.kdf === 'scrypt'
      ? await scryptKey(password, sealed.salt, kdf)
      : await pbkdf2Key(password, salt, kdf);
  try {
    return new TextDecoder().decode(gcm(key, iv).decrypt(ciphertext));
  } catch {
    throw new BackupDecryptError();
  } finally {
    key.fill(0);
  }
}
