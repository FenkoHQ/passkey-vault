import { readFileSync } from 'fs';
import { join } from 'path';
import { buildInput, IMPORT_PARSERS, materialize, parseImport } from '../../src/porting/import';
import { buildExport } from '../../src/porting/export';
import {
  buildBackup,
  buildEnvelope,
  DEFAULT_BACKUP_KDF,
  readBackup,
  readEnvelope,
  UnsupportedBackupError,
  type Pbkdf2BackupKdf,
} from '../../src/porting/backup-format';
import { decryptBackup, encryptBackup } from '../../src/crypto/backup-crypto';
import { arrayBufferToBase64 } from '../../src/utils/base64';

const PASSWORD = 'correct horse battery';

/** Encrypted exports the released writers produced, frozen. */
const released = JSON.parse(
  readFileSync(join(__dirname, '../fixtures/released-backups.json'), 'utf8')
);
const EMPTY_VAULT = { passkeys: [], totpEntries: [] };
const APP = { platform: 'test', version: '0.0.0' };

let pkcs8 = '';

beforeAll(async () => {
  const pair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  pkcs8 = arrayBufferToBase64(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
});

function passkey(extra: Record<string, unknown> = {}) {
  return {
    id: 'Y3JlZC1pZA',
    credentialId: 'Y3JlZC1pZA',
    type: 'public-key',
    rpId: 'github.com',
    origin: 'https://github.com',
    user: { id: 'dXNlcg', name: 'ali', displayName: 'Ali' },
    privateKey: pkcs8,
    publicKey: '',
    createdAt: 1750000000000,
    counter: 3,
    ...extra,
  };
}

const TOTP = {
  id: 'totp-1',
  type: 'totp',
  issuer: 'GitHub',
  account: 'ali',
  secretB64: 'SGk=',
  algorithm: 'SHA1',
  digits: 6,
  period: 30,
  counter: 0,
  createdAt: 1750000000000,
};

/** The popup's 1.0 export, before formatVersion existed. */
function v1Extension() {
  return {
    version: '1.0',
    exportType: 'full',
    exportedAt: '2026-01-01T00:00:00.000Z',
    passkeys: [passkey()],
    totpEntries: [TOTP],
  };
}

/** The mobile app's export, before formatVersion existed. */
function v1Android() {
  return {
    version: 'fenko-vault-android-0.1.0',
    exportType: 'full',
    exportedAt: 1767225600000,
    passkeys: [passkey()],
    totpEntries: [TOTP],
    deletions: [{ kind: 'totp', id: 'gone', deletedAt: 1 }],
    syncConfig: { enabled: false, chainId: null, deviceId: null, deviceName: null, seedHash: null },
    syncDevices: null,
    customRelays: ['wss://relay.example'],
  };
}

/** Encrypt the way 0.13.x and earlier did: PBKDF2, here with WebCrypto as on mobile. */
async function webCryptoEnvelope(plaintext: string, kdf: Pbkdf2BackupKdf = DEFAULT_BACKUP_KDF) {
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const material = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(PASSWORD),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  const key = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: kdf.iterations, hash: kdf.hash },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  const data = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    new TextEncoder().encode(plaintext)
  );
  return {
    ciphertext: arrayBufferToBase64(data),
    iv: arrayBufferToBase64(iv.buffer),
    salt: arrayBufferToBase64(salt.buffer),
    kdf,
  };
}

/** What the import page does: envelope → background decrypt → parse. */
async function importFile(text: string) {
  const sealed = readEnvelope(JSON.parse(text));
  const plain = sealed ? await decryptBackup(sealed, PASSWORD) : text;
  return materialize(parseImport('backup.json', plain), EMPTY_VAULT);
}

// What 0.13.x runs on the `encryption` record of a v2 envelope, copied
// verbatim. Null makes its readEnvelope() throw UnsupportedBackupError.
const v0_13 = {
  supportedKdf(value: unknown) {
    const KDF_HASHES = ['SHA-256', 'SHA-512'] as const;
    const kdf = value as Record<string, unknown> | null;
    if (!kdf || kdf.kdf !== 'PBKDF2' || kdf.cipher !== 'AES-256-GCM') {
      return null;
    }
    const hash = KDF_HASHES.find((name) => name === kdf.hash);
    const iterations = kdf.iterations;
    if (
      !hash ||
      typeof iterations !== 'number' ||
      !Number.isInteger(iterations) ||
      iterations < 10_000 ||
      iterations > 10_000_000
    ) {
      return null;
    }
    return { kdf: 'PBKDF2', hash, iterations, cipher: 'AES-256-GCM' };
  },
};

// The checks builds without v2 support run, copied verbatim.
const v1 = {
  extensionDetect: (json: Record<string, unknown>) =>
    Boolean(json && (Array.isArray(json.passkeys) || Array.isArray(json.totpEntries))),
  extensionEncrypted: (data: Record<string, unknown>) =>
    Boolean(data?.encrypted === true && data.data && data.iv && data.salt),
  mobileEncrypted: (payload: Record<string, unknown>) =>
    Boolean(payload.encrypted === true && payload.data && payload.iv && payload.salt),
};

describe('v1 backups keep importing', () => {
  it('reads the extension 1.0 plain file', async () => {
    const ready = await importFile(JSON.stringify(v1Extension()));
    expect(ready.passkeys[0]).toMatchObject({ id: 'Y3JlZC1pZA', rpId: 'github.com', counter: 3 });
    expect(ready.totpEntries[0]).toMatchObject({ id: 'totp-1', issuer: 'GitHub' });
  });

  it('reads the Android plain file, sync settings included', async () => {
    const ready = await importFile(JSON.stringify(v1Android()));
    expect(ready.passkeys).toHaveLength(1);
    expect(ready.totpEntries).toHaveLength(1);

    const vault = readBackup(v1Android());
    expect(vault?.customRelays).toEqual(['wss://relay.example']);
    expect(vault?.deletions).toHaveLength(1);
  });

  it('reads the extension 1.0 encrypted file', async () => {
    const sealed = await webCryptoEnvelope(JSON.stringify(v1Extension()));
    const file = {
      encrypted: true,
      version: '1.0',
      exportedAt: '2026-01-01T00:00:00.000Z',
      passkeyCount: 1,
      totpCount: 1,
      data: sealed.ciphertext,
      iv: sealed.iv,
      salt: sealed.salt,
      algorithm: 'AES-256-GCM',
    };

    expect(readEnvelope(file)?.kdf).toEqual(DEFAULT_BACKUP_KDF);
    const ready = await importFile(JSON.stringify(file));
    expect(ready.passkeys).toHaveLength(1);
    expect(ready.totpEntries).toHaveLength(1);
  });

  it('reads the Android encrypted file', async () => {
    const sealed = await webCryptoEnvelope(JSON.stringify(v1Android()));
    const file = {
      encrypted: true,
      version: '1.0',
      exportedAt: '2026-01-01T00:00:00.000Z',
      data: sealed.ciphertext,
      iv: sealed.iv,
      salt: sealed.salt,
      algorithm: 'AES-256-GCM',
    };

    const ready = await importFile(JSON.stringify(file));
    expect(ready.passkeys).toHaveLength(1);
    expect(ready.totpEntries).toHaveLength(1);
  });
});

describe('backups written by released versions', () => {
  it.each([
    ['0.12 (v1, KDF not recorded)', released.extension_0_12],
    ['0.13 (v2, PBKDF2 recorded)', released.extension_0_13],
  ])('imports the encrypted export of %s', async (_label, file) => {
    const sealed = readEnvelope(file);
    expect(sealed?.kdf).toEqual(DEFAULT_BACKUP_KDF);

    const vault = readBackup(JSON.parse(await decryptBackup(sealed!, released.password)));
    expect(vault?.passkeys).toEqual([released.passkey]);
    expect(vault?.totpEntries).toEqual([released.totp]);
  });

  it('keeps the folders of the 0.13 export', async () => {
    const sealed = readEnvelope(released.extension_0_13);
    const vault = readBackup(JSON.parse(await decryptBackup(sealed!, released.password)));
    expect(vault).toMatchObject(released.folders);
  });
});

describe('v2 backups', () => {
  it('round-trips the plain export, algorithm recorded', async () => {
    const file = buildExport('fenko-json', {
      passkeys: [passkey({ algorithm: -7 })],
      totpEntries: [TOTP as never],
    });
    const doc = JSON.parse(file.content);
    expect(doc).toMatchObject({ format: 'fenko-vault-backup', formatVersion: 2 });
    expect(doc.app).toEqual({ platform: 'browser-extension', version: 'unknown' });

    const ready = await importFile(file.content);
    expect(ready.passkeys[0]).toMatchObject({ id: 'Y3JlZC1pZA', algorithm: -7, counter: 3 });
    expect(ready.totpEntries[0]).toMatchObject({ id: 'totp-1' });
  });

  it('round-trips the encrypted export and records its KDF', async () => {
    const plaintext = JSON.stringify(buildBackup({ passkeys: [passkey()], totpEntries: [] }, APP));
    const envelope = buildEnvelope(await encryptBackup(plaintext, PASSWORD), APP);

    // tests/setup.ts lowers N; tests/kdf.test.ts pins the production profile.
    expect(envelope.formatVersion).toBe(2);
    expect(envelope.encryption).toEqual({
      kdf: 'scrypt',
      N: 1024,
      r: 8,
      p: 1,
      cipher: 'AES-256-GCM',
      salt: expect.any(String),
      iv: expect.any(String),
    });
    const ready = await importFile(JSON.stringify(envelope));
    expect(ready.passkeys[0]).toMatchObject({ id: 'Y3JlZC1pZA', algorithm: -7 });
  });

  it('still imports a 0.13.x envelope, which recorded PBKDF2', async () => {
    const plaintext = JSON.stringify(buildBackup({ passkeys: [passkey()], totpEntries: [] }, APP));
    const envelope = buildEnvelope(await webCryptoEnvelope(plaintext), APP);

    expect(envelope.encryption).toMatchObject({
      kdf: 'PBKDF2',
      hash: 'SHA-256',
      iterations: 100000,
      cipher: 'AES-256-GCM',
    });
    const ready = await importFile(JSON.stringify(envelope));
    expect(ready.passkeys[0]).toMatchObject({ id: 'Y3JlZC1pZA', algorithm: -7 });
  });

  it('is refused by 0.13.x as a newer backup once its key comes from scrypt', async () => {
    const scrypt = buildEnvelope(await encryptBackup('{}', PASSWORD), APP);
    const pbkdf2 = buildEnvelope(await webCryptoEnvelope('{}'), APP);

    expect(v0_13.supportedKdf(scrypt.encryption)).toBeNull();
    expect(v0_13.supportedKdf(pbkdf2.encryption)).toEqual(DEFAULT_BACKUP_KDF);
  });

  it('derives from the recorded KDF, not from defaults', async () => {
    const kdf: Pbkdf2BackupKdf = { ...DEFAULT_BACKUP_KDF, hash: 'SHA-512', iterations: 20000 };
    const plaintext = JSON.stringify(buildBackup({ passkeys: [passkey()], totpEntries: [] }, APP));
    const envelope = buildEnvelope(await webCryptoEnvelope(plaintext, kdf), APP);

    const ready = await importFile(JSON.stringify(envelope));
    expect(ready.passkeys).toHaveLength(1);

    const { ciphertext, encryption } = envelope;
    const { iv, salt } = encryption;
    await expect(
      decryptBackup({ ciphertext, iv, salt, kdf: DEFAULT_BACKUP_KDF }, PASSWORD)
    ).rejects.toThrow();
  });

  it('decrypts a mobile v2 envelope with the extension crypto', async () => {
    const plaintext = JSON.stringify(
      buildBackup({ ...readBackup(v1Android())!, passkeys: [passkey()] }, APP)
    );
    const envelope = buildEnvelope(await webCryptoEnvelope(plaintext), APP);
    const ready = await importFile(JSON.stringify(envelope));
    expect(ready.passkeys).toHaveLength(1);
    expect(ready.totpEntries).toHaveLength(1);
  });

  it('is not recognised by the checks of builds that only know v1', async () => {
    const plain = buildBackup({ passkeys: [passkey()], totpEntries: [TOTP] }, APP);
    const envelope = buildEnvelope(await encryptBackup(JSON.stringify(plain), PASSWORD), APP);
    const pbkdf2Envelope = buildEnvelope(await webCryptoEnvelope(JSON.stringify(plain)), APP);

    for (const doc of [plain, envelope, pbkdf2Envelope] as Array<Record<string, unknown>>) {
      expect(v1.extensionDetect(doc)).toBe(false);
      expect(v1.extensionEncrypted(doc)).toBe(false);
      expect(v1.mobileEncrypted(doc)).toBe(false);
      // Old mobile reads these top-level keys directly; none may carry data.
      for (const key of ['passkeys', 'totpEntries', 'totp_entries', 'deletions', 'syncConfig']) {
        expect(doc[key]).toBeUndefined();
      }
      // No other parser an old build ships may claim it either.
      const input = buildInput('backup.json', JSON.stringify(doc));
      const claimed = IMPORT_PARSERS.filter((p) => p.id !== 'fenko-json' && p.detect(input));
      expect(claimed.map((p) => p.id)).toEqual([]);
    }
  });
});

describe('newer backups are refused', () => {
  it('refuses a v3 plain file without importing anything', () => {
    const v3 = {
      ...buildBackup({ passkeys: [passkey()], totpEntries: [] }, APP),
      formatVersion: 3,
    };
    expect(() => readBackup(v3)).toThrow(UnsupportedBackupError);
    expect(() => parseImport('backup.json', JSON.stringify(v3))).toThrow(UnsupportedBackupError);
  });

  it('refuses a v3 envelope before asking for a password', async () => {
    const v3 = {
      ...buildEnvelope(await encryptBackup('{}', PASSWORD), APP),
      formatVersion: 3,
    };
    expect(() => readEnvelope(v3)).toThrow(UnsupportedBackupError);
  });

  it('refuses a KDF this build cannot run', async () => {
    const envelope = buildEnvelope(await webCryptoEnvelope('{}'), APP);
    const crafted = [
      { ...envelope.encryption, kdf: 'argon2id' },
      { ...envelope.encryption, hash: 'MD5' },
      { ...envelope.encryption, iterations: 1e9 },
      { ...envelope.encryption, cipher: 'XChaCha20-Poly1305' },
    ];
    for (const encryption of crafted) {
      expect(() => readEnvelope({ ...envelope, encryption })).toThrow(UnsupportedBackupError);
    }
    await expect(
      decryptBackup(
        {
          ciphertext: 'AAAA',
          iv: 'AAAA',
          salt: 'AAAA',
          kdf: { ...DEFAULT_BACKUP_KDF, iterations: 1e9 },
        },
        PASSWORD
      )
    ).rejects.toThrow(UnsupportedBackupError);
  });
});

describe('passkey algorithm ids', () => {
  it('skips each unknown algorithm with a warning, keeping the rest', async () => {
    const file = JSON.stringify(
      buildBackup(
        {
          passkeys: [
            passkey({ id: 'es256', credentialId: 'es256', algorithm: -7 }),
            passkey({ id: 'legacy', credentialId: 'legacy' }),
            passkey({ id: 'eddsa', credentialId: 'eddsa', rpId: 'ed.example', algorithm: -8 }),
            passkey({ id: 'junk', credentialId: 'junk', rpId: 'junk.example', algorithm: 'x' }),
          ],
          totpEntries: [],
        },
        APP
      )
    );

    const ready = await materialize(parseImport('backup.json', file), EMPTY_VAULT);
    expect(ready.passkeys.map((p) => [p.id, p.algorithm])).toEqual([
      ['es256', -7],
      ['legacy', -7],
    ]);
    expect(ready.warnings).toHaveLength(2);
    expect(ready.warnings[0]).toMatch(/ed\.example.*-8/);
    expect(ready.warnings[1]).toMatch(/junk\.example/);
  });
});

describe('folders in backups', () => {
  const FOLDERS = {
    folders: [{ id: 'work', name: 'Work', parentId: null, createdAt: 1, updatedAt: 2 }],
    memberships: [{ recordKind: 'totp', recordId: 'totp-1', folderId: 'work', updatedAt: 3 }],
  };

  it('carries folders through a v2 export and import', async () => {
    const file = buildExport('fenko-json', {
      passkeys: [passkey()],
      totpEntries: [TOTP as never],
      folders: FOLDERS as never,
    });
    expect(JSON.parse(file.content).vault).toMatchObject(FOLDERS);

    const ready = await importFile(file.content);
    expect(ready.folders).toEqual(FOLDERS);
  });

  it('carries folders through an encrypted v2 backup', async () => {
    const plaintext = JSON.stringify(
      buildBackup({ passkeys: [passkey()], totpEntries: [TOTP], ...FOLDERS }, APP)
    );
    const envelope = buildEnvelope(await webCryptoEnvelope(plaintext), APP);

    const ready = await importFile(JSON.stringify(envelope));
    expect(ready.folders).toEqual(FOLDERS);
  });

  it('has no folders for a v1 backup, so its records land at the root', async () => {
    for (const doc of [v1Extension(), v1Android()]) {
      const ready = await importFile(JSON.stringify(doc));
      expect(ready.totpEntries).toHaveLength(1);
      expect(ready.folders).toBeUndefined();
    }
  });

  it('does not hand a v2 backup without folders an empty tree', async () => {
    const file = buildExport('fenko-json', { passkeys: [passkey()], totpEntries: [] });

    expect((await importFile(file.content)).folders).toBeUndefined();
  });
});
