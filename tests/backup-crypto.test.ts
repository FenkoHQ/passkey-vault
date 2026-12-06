/**
 * Encrypted backups: a new one records its scrypt KDF in the v2 envelope,
 * older files from the extension and from the mobile apps still open, and a
 * file from a newer version is told apart from a wrong password. The older
 * files are built here the way those builds built them, not with the code
 * under test.
 */

import { createCipheriv, pbkdf2Sync, randomBytes } from 'crypto';
import { readFileSync } from 'fs';
import { join } from 'path';
import { decryptBackup, encryptBackup, BackupDecryptError } from '../src/crypto/backup-crypto';
import {
  buildEnvelope,
  checkBackupPassword,
  DEFAULT_BACKUP_KDF,
  readEnvelope,
  UnsupportedBackupError,
  type SealedBackup,
} from '../src/porting/backup-format';
import { loadBackground, useFakeStorage } from './helpers/pin-background';

jest.mock('../src/sync/sync-service', () => ({
  syncService: {
    initialize: jest.fn(async () => {}),
    disconnect: jest.fn(async () => {}),
    requestSync: jest.fn(async () => {}),
    broadcastPasskeyUpdate: jest.fn(async () => {}),
    getStatus: jest.fn(() => ({ connected: false })),
    getDebugLogs: jest.fn(() => []),
    clearDebugLogs: jest.fn(),
  },
}));

const PASSWORD = 'tangerine orbit velvet canyon';
const PLAINTEXT = JSON.stringify({ version: '1.0', passkeys: [{ id: 'p' }], totpEntries: [] });

const APP = { platform: 'test', version: '0.0.0' };
const SCRYPT_KDF = { kdf: 'scrypt', N: 1024, r: 8, p: 1, cipher: 'AES-256-GCM' };

/** Encrypted exports the released writers produced, frozen. */
const released = JSON.parse(
  readFileSync(join(__dirname, 'fixtures/released-backups.json'), 'utf8')
);

/** What popup.ts wrote before KDF records (v1): PBKDF2 over the raw password. */
function legacyBackup(plaintext: string, password: string) {
  const salt = randomBytes(32);
  const iv = randomBytes(12);
  const key = pbkdf2Sync(password, salt, 100000, 32, 'sha256');
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const body = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return {
    encrypted: true,
    version: '1.0',
    data: Buffer.concat([body, cipher.getAuthTag()]).toString('base64'),
    iv: iv.toString('base64'),
    salt: salt.toString('base64'),
    algorithm: 'AES-256-GCM',
  };
}

/** The mobile app's v1 export, verbatim: WebCrypto PBKDF2 and AES-GCM. */
async function legacyMobileBackup(plaintext: string, password: string) {
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const material = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  const key = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    new TextEncoder().encode(plaintext)
  );
  return {
    encrypted: true,
    version: '1.0',
    exportedAt: new Date().toISOString(),
    data: Buffer.from(encrypted).toString('base64'),
    iv: Buffer.from(iv).toString('base64'),
    salt: Buffer.from(salt).toString('base64'),
    algorithm: 'AES-256-GCM',
  };
}

/** What the import page and the mobile app do with a file. */
function openFile(file: unknown, password: string): Promise<string> {
  return decryptBackup(readEnvelope(file) as SealedBackup, password);
}

describe('a new encrypted backup', () => {
  it('records its KDF, parameters and salt', async () => {
    const sealed = await encryptBackup(PLAINTEXT, PASSWORD);

    expect(sealed).toEqual({
      ciphertext: expect.any(String),
      iv: expect.any(String),
      salt: expect.any(String),
      kdf: SCRYPT_KDF,
    });
    expect(Buffer.from(sealed.salt, 'base64')).toHaveLength(32);
    expect(Buffer.from(sealed.iv, 'base64')).toHaveLength(12);
    expect(buildEnvelope(sealed, APP).encryption).toEqual({
      ...SCRYPT_KDF,
      salt: sealed.salt,
      iv: sealed.iv,
    });
  });

  it('round-trips through a file', async () => {
    const file = JSON.stringify(buildEnvelope(await encryptBackup(PLAINTEXT, PASSWORD), APP));

    expect(await openFile(JSON.parse(file), PASSWORD)).toBe(PLAINTEXT);
  });

  it('round-trips a backup larger than the engine argument limit', async () => {
    const plaintext = JSON.stringify({ passkeys: 'x'.repeat(1_000_000) });
    expect(await decryptBackup(await encryptBackup(plaintext, PASSWORD), PASSWORD)).toBe(plaintext);
  });

  it('opens with the passphrase however its accents were typed', async () => {
    const backup = await encryptBackup(PLAINTEXT, 'crème brûlée au café');
    expect(await decryptBackup(backup, 'crème brûlée au café')).toBe(PLAINTEXT);
  });

  it('rejects a wrong password and a damaged file as such', async () => {
    const backup = await encryptBackup(PLAINTEXT, PASSWORD);
    await expect(decryptBackup(backup, `${PASSWORD}!`)).rejects.toBeInstanceOf(BackupDecryptError);

    const bytes = Buffer.from(backup.ciphertext, 'base64');
    bytes[3] ^= 1;
    const damaged = { ...backup, ciphertext: bytes.toString('base64') };
    await expect(decryptBackup(damaged, PASSWORD)).rejects.toBeInstanceOf(BackupDecryptError);
    await expect(decryptBackup({ ...backup, iv: 'AAAA' }, PASSWORD)).rejects.toBeInstanceOf(
      BackupDecryptError
    );
  });
});

describe('an older backup', () => {
  it('from the extension still imports', async () => {
    const backup = legacyBackup(PLAINTEXT, PASSWORD);
    expect(readEnvelope(backup)?.kdf).toEqual(DEFAULT_BACKUP_KDF);
    expect(await openFile(backup, PASSWORD)).toBe(PLAINTEXT);
  });

  it('from the mobile app still imports', async () => {
    const backup = await legacyMobileBackup(PLAINTEXT, 'short');
    expect(await openFile(backup, 'short')).toBe(PLAINTEXT);
  });

  it.each([
    ['0.12, which recorded no KDF', released.extension_0_12],
    ['0.13, which recorded PBKDF2', released.extension_0_13],
  ])('written by %s still imports', async (_label, file) => {
    const vault = JSON.parse(await openFile(file, released.password));
    expect((vault.vault ?? vault).passkeys).toEqual([released.passkey]);
  });

  it('keeps hashing the password bytes as typed, without normalising them', async () => {
    const decomposed = 'cafe\u0301 passphrase';
    const backup = legacyBackup(PLAINTEXT, decomposed);
    expect(await openFile(backup, decomposed)).toBe(PLAINTEXT);
    await expect(openFile(backup, decomposed.normalize('NFC'))).rejects.toBeInstanceOf(
      BackupDecryptError
    );
  });

  it('with a wrong password is still a wrong password', async () => {
    await expect(openFile(legacyBackup(PLAINTEXT, PASSWORD), 'not it')).rejects.toBeInstanceOf(
      BackupDecryptError
    );
    await expect(
      openFile({ ...legacyBackup(PLAINTEXT, PASSWORD), salt: 'AAAA' }, PASSWORD)
    ).rejects.toBeInstanceOf(BackupDecryptError);
  });
});

describe('a backup from a newer version', () => {
  const envelope = async () => buildEnvelope(await encryptBackup(PLAINTEXT, PASSWORD), APP);

  it.each([
    ['an unknown KDF', { kdf: 'argon2id', m: 65536, t: 3, p: 1 }],
    ['scrypt parameters that are not numbers', { N: '131072' }],
    ['an unknown cipher', { cipher: 'XChaCha20-Poly1305' }],
  ])('with %s is refused before any password is asked for', async (_label, change) => {
    const file = await envelope();
    const crafted = { ...file, encryption: { ...file.encryption, ...change } };

    expect(() => readEnvelope(crafted)).toThrow(UnsupportedBackupError);
    expect(() => readEnvelope(crafted)).toThrow(/newer version/);
  });

  it.each([
    ['scrypt beyond the memory this build allows', { N: 2 ** 22 }],
    ['a salt this build would not derive from', { salt: 'AAAA' }],
  ])('with %s fails as unsupported, not as a wrong password', async (_label, change) => {
    const file = await envelope();
    const crafted = { ...file, encryption: { ...file.encryption, ...change } };

    await expect(openFile(crafted, PASSWORD)).rejects.toBeInstanceOf(UnsupportedBackupError);
    await expect(openFile(crafted, PASSWORD)).rejects.toMatchObject({
      code: 'UNSUPPORTED_BACKUP',
      message: expect.stringMatching(/newer version/),
    });
  });

  it('with a higher formatVersion is refused whatever its KDF', async () => {
    const v3 = { ...(await envelope()), formatVersion: 3 };
    expect(() => readEnvelope(v3)).toThrow(UnsupportedBackupError);
  });
});

describe('backup passwords', () => {
  it('need 12 characters, counted as a person counts them', () => {
    expect(checkBackupPassword('elevenchars')).toBe('too-short');
    expect(checkBackupPassword('twelve chars')).toBeNull();
    expect(checkBackupPassword('🔑'.repeat(11))).toBe('too-short');
    expect(checkBackupPassword('🔑'.repeat(12))).toBeNull();
    expect(checkBackupPassword(undefined)).toBe('too-short');
  });
});

describe('the background', () => {
  beforeEach(() => {
    useFakeStorage();
  });

  it('encrypts with the KDF recorded and decrypts what it wrote', async () => {
    const { send } = await loadBackground();

    const encrypted = await send({
      type: 'ENCRYPT_BACKUP',
      payload: { data: PLAINTEXT, password: PASSWORD },
    });
    expect(encrypted.success).toBe(true);
    const fields = encrypted.encrypted as { data: string; iv: string; salt: string; kdf: unknown };
    expect(fields.kdf).toEqual(SCRYPT_KDF);

    // What the import page forwards from the file's envelope.
    const { data, iv, salt, kdf } = fields;
    const decrypted = await send({
      type: 'DECRYPT_BACKUP',
      payload: { data, iv, salt, kdf, password: PASSWORD },
    });
    expect(decrypted).toEqual({ success: true, data: PLAINTEXT });
  });

  it('refuses a backup password under 12 characters', async () => {
    const { send } = await loadBackground();
    const encrypted = await send({
      type: 'ENCRYPT_BACKUP',
      payload: { data: PLAINTEXT, password: 'eleven char' },
    });
    expect(encrypted).toMatchObject({ success: false, error: expect.stringMatching(/12/) });
  });

  it('still decrypts an older backup', async () => {
    const { send } = await loadBackground();
    const { data, iv, salt } = legacyBackup(PLAINTEXT, 'old8char');
    const unrecorded = await send({
      type: 'DECRYPT_BACKUP',
      payload: { data, iv, salt, password: 'old8char' },
    });
    const recorded = await send({
      type: 'DECRYPT_BACKUP',
      payload: { data, iv, salt, kdf: DEFAULT_BACKUP_KDF, password: 'old8char' },
    });
    expect(unrecorded).toEqual({ success: true, data: PLAINTEXT });
    expect(recorded).toEqual({ success: true, data: PLAINTEXT });
  });

  it('says a newer backup is unsupported, and a wrong password is wrong', async () => {
    const { send } = await loadBackground();
    const sealed = await encryptBackup(PLAINTEXT, PASSWORD);
    const { ciphertext: data, iv, salt, kdf } = sealed;

    const newer = await send({
      type: 'DECRYPT_BACKUP',
      payload: { data, iv, salt, kdf: { ...kdf, kdf: 'argon2id' }, password: PASSWORD },
    });
    const wrong = await send({
      type: 'DECRYPT_BACKUP',
      payload: { data, iv, salt, kdf, password: 'not the password' },
    });

    expect(newer).toMatchObject({ success: false, code: 'UNSUPPORTED_BACKUP' });
    expect(wrong).toMatchObject({ success: false });
    expect(wrong.code).toBeUndefined();
  });
});
