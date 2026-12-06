import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { materialize, parseImport, type StoredPasskeyRecord } from '../../src/porting/import';
import { buildExport } from '../../src/porting/export';
import { readBackup } from '../../src/porting/backup-format';
import { arrayBufferToBase64, uint8ArrayToBase64 } from '../../src/utils/base64';

const EMPTY_VAULT = { passkeys: [], totpEntries: [] };
const SEED = Uint8Array.from({ length: 32 }, (_, i) => 255 - i);
const ML_DSA_65 = -49;

let es256: StoredPasskeyRecord;
let mlDsa: StoredPasskeyRecord;

function record(id: string, fields: Partial<StoredPasskeyRecord>): StoredPasskeyRecord {
  return {
    id,
    credentialId: id,
    type: 'public-key',
    rpId: 'example.com',
    origin: 'https://example.com',
    user: { id: 'dXNlcg', name: 'ali', displayName: 'Ali' },
    privateKey: '',
    publicKey: '',
    createdAt: 1750000000000,
    counter: 2,
    backupEligible: true,
    backupState: true,
    backupSource: 'created',
    ...fields,
  };
}

beforeAll(async () => {
  const pair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  es256 = record('ZXMyNTYtY3JlZA', {
    privateKey: arrayBufferToBase64(await crypto.subtle.exportKey('pkcs8', pair.privateKey)),
    publicKey: arrayBufferToBase64(await crypto.subtle.exportKey('raw', pair.publicKey)),
  });
  mlDsa = record('bWxkc2EtY3JlZA', {
    privateKey: uint8ArrayToBase64(SEED),
    publicKey: uint8ArrayToBase64(ml_dsa65.keygen(SEED).publicKey),
    algorithm: ML_DSA_65,
    prfKey: 'q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA',
  });
});

describe('an ML-DSA passkey in a Fenko backup', () => {
  it('survives a v2 export and import with its seed and key type', async () => {
    const file = buildExport('fenko-json', { passkeys: [es256, mlDsa], totpEntries: [] });
    const ready = await materialize(parseImport(file.fileName, file.content), EMPTY_VAULT);

    expect(file.skippedPasskeys).toBe(0);
    expect(ready.warnings).toEqual([]);
    expect(ready.passkeys.find((p) => p.id === mlDsa.id)).toMatchObject({
      privateKey: mlDsa.privateKey,
      publicKey: mlDsa.publicKey,
      algorithm: ML_DSA_65,
      prfKey: mlDsa.prfKey,
      counter: 2,
    });
    expect(ready.passkeys.find((p) => p.id === es256.id)?.algorithm).toBe(-7);
  });

  it('is written only in the v2 shape an older build refuses', () => {
    const file = buildExport('fenko-json', { passkeys: [mlDsa], totpEntries: [] });
    const doc = JSON.parse(file.content);

    expect(doc.formatVersion).toBe(2);
    expect(doc.passkeys).toBeUndefined();
    expect(readBackup(doc)?.passkeys).toHaveLength(1);
  });

  it('takes its public key from the seed, not from the file', async () => {
    const forged = { ...mlDsa, publicKey: es256.publicKey };
    const file = buildExport('fenko-json', { passkeys: [forged], totpEntries: [] });
    const ready = await materialize(parseImport(file.fileName, file.content), EMPTY_VAULT);

    expect(ready.passkeys[0].publicKey).toBe(mlDsa.publicKey);
  });

  it('is skipped with a warning when its seed is not 32 bytes', async () => {
    const broken = { ...mlDsa, privateKey: uint8ArrayToBase64(SEED.slice(1)) };
    const file = buildExport('fenko-json', { passkeys: [broken, es256], totpEntries: [] });
    const ready = await materialize(parseImport(file.fileName, file.content), EMPTY_VAULT);

    expect(ready.passkeys.map((p) => p.id)).toEqual([es256.id]);
    expect(ready.warnings[0]).toMatch(/example\.com: ML-DSA seed must be 32 bytes/);
  });

  it('is still refused when the file names a key type this build cannot sign', async () => {
    const file = buildExport('fenko-json', {
      passkeys: [{ ...mlDsa, algorithm: -50 }],
      totpEntries: [],
    });
    const ready = await materialize(parseImport(file.fileName, file.content), EMPTY_VAULT);

    expect(ready.passkeys).toEqual([]);
    expect(ready.warnings[0]).toMatch(/-50/);
  });
});

describe('formats with no key type', () => {
  it.each(['cxf', 'passkey-csv'] as const)(
    '%s leaves ML-DSA passkeys out and counts them',
    (format) => {
      const file = buildExport(format, { passkeys: [es256, mlDsa], totpEntries: [] });

      expect(file.skippedPasskeys).toBe(1);
      expect(file.content).toContain(es256.privateKey.slice(0, 40));
      expect(file.content).not.toContain(mlDsa.privateKey);
    }
  );

  it('reports nothing skipped for an MFA-only format', () => {
    const file = buildExport('totp-csv', { passkeys: [mlDsa], totpEntries: [] });

    expect(file.skippedPasskeys).toBe(0);
  });
});
