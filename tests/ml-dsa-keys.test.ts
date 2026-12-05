import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ES256, ML_DSA_44, ML_DSA_65, pickAlgorithm } from '../src/utils/algorithms';
import { mlDsaPublicKey, mlDsaSpki } from '../src/crypto/ml-dsa';
import { mlDsaPublicKeyToCose } from '../src/background/cbor';
import { generatePasskeyKey, signWithPasskey } from '../src/background/passkey-keys';
import { decodeCbor } from './helpers/cbor-strict';
import { bs, hex } from './helpers/bytes';
import { mlDsaSpkiFor } from './helpers/rp-verifier';

const params = (...algs: unknown[]) => algs.map((alg) => ({ type: 'public-key', alg }));
const SEED = Uint8Array.from({ length: 32 }, (_, i) => i);
const MESSAGE = new TextEncoder().encode('authenticatorData || clientDataHash');

function base64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64');
}

// jsdom's Uint8Array is not Node's, so copy out of Buffer before handing bytes to noble.
function fromBase64(value: string): Uint8Array {
  return Uint8Array.from(Buffer.from(value, 'base64'));
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', bs(bytes))));
}

describe('pickAlgorithm', () => {
  it.each([
    ['the RP prefers ML-DSA-65', params(-49, -7), ML_DSA_65],
    ['the RP prefers ML-DSA-44', params(-48, -8, -7, -257), ML_DSA_44],
    ['the RP prefers ES256', params(-7, -49), ES256],
    ['ML-DSA-87 is skipped', params(-50, -49, -7), ML_DSA_65],
    ['EdDSA is skipped', params(-8, -48), ML_DSA_44],
    ['no list means the client defaults', [], ES256],
    ['an absent list means the client defaults', undefined, ES256],
    ['an unknown type is skipped', [{ type: 'secret-key', alg: -49 }, ...params(-7)], ES256],
  ])('%s', (_label, list, expected) => {
    expect(pickAlgorithm(list, 'on')).toBe(expected);
  });

  it('issues ES256 only when ML-DSA is turned off', () => {
    expect(pickAlgorithm(params(-48, -49, -7), 'off')).toBe(ES256);
    expect(pickAlgorithm(params(-49), 'off')).toBeNull();
  });

  it('returns null when nothing listed is issuable', () => {
    expect(pickAlgorithm(params(-8, -257, -50), 'on')).toBeNull();
  });
});

describe('ML-DSA keys', () => {
  // OpenSSL 4.1 output for this seed: `openssl genpkey -algorithm ML-DSA-xx
  // -pkeyopt hexseed:000102...1f`, then `openssl pkey -pubout -outform DER`.
  // Pins both the seed expansion and the RFC 9881 SubjectPublicKeyInfo.
  it.each([
    [ML_DSA_44, 1334, '837832708c5236d951581f1fddf2b79991b3424a0486d16da1ddad0fd69701be'],
    [ML_DSA_65, 1974, 'b8b62131bfbe84433efb2273d7f5b87f7a22854a2cfd366fc2aead86d837c52d'],
  ])('alg %i: seed expands to the public key OpenSSL derives', async (alg, length, digest) => {
    const spki = mlDsaSpki(alg, mlDsaPublicKey(alg, SEED));

    expect(spki).toHaveLength(length);
    expect(await sha256Hex(spki)).toBe(digest);
    expect(hex(spki)).toBe(hex(mlDsaSpkiFor(alg, mlDsaPublicKey(alg, SEED))));
  });

  it.each([
    [ML_DSA_44, 1312],
    [ML_DSA_65, 1952],
  ])('alg %i: COSE key is AKP with alg and pub, in canonical CBOR', (alg, length) => {
    const pub = mlDsaPublicKey(alg, SEED);
    const { value } = decodeCbor(mlDsaPublicKeyToCose(alg, pub));
    const cose = value as Map<number, unknown>;

    expect([...cose.keys()]).toEqual([1, 3, -1]);
    expect(cose.get(1)).toBe(7);
    expect(cose.get(3)).toBe(alg);
    expect(hex(cose.get(-1) as Uint8Array)).toBe(hex(pub));
    expect(pub).toHaveLength(length);
  });

  it('refuses a seed that is not 32 bytes', () => {
    expect(() => mlDsaPublicKey(ML_DSA_65, new Uint8Array(31))).toThrow(/32 bytes/);
  });
});

describe('generatePasskeyKey', () => {
  it.each([
    [ML_DSA_44, ml_dsa44],
    [ML_DSA_65, ml_dsa65],
  ])('alg %i stores only the 32-byte seed', async (alg, dsa) => {
    const key = await generatePasskeyKey(alg);
    const seed = fromBase64(key.privateKey);

    expect(key.algorithm).toBe(alg);
    expect(seed).toHaveLength(32);
    expect(key.publicKey).toBe(base64(dsa.keygen(seed).publicKey));
  });

  it('keeps ES256 keys as PKCS#8 and a raw point', async () => {
    const key = await generatePasskeyKey(ES256);

    expect(key.algorithm).toBe(ES256);
    expect(fromBase64(key.publicKey)[0]).toBe(0x04);
    await expect(
      crypto.subtle.importKey(
        'pkcs8',
        bs(fromBase64(key.privateKey)),
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['sign']
      )
    ).resolves.toBeDefined();
  });

  it('refuses an algorithm the vault does not issue', async () => {
    await expect(generatePasskeyKey(-50)).rejects.toThrow(/Unsupported/);
  });
});

describe('signWithPasskey', () => {
  it.each([
    [ML_DSA_44, ml_dsa44, 2420],
    [ML_DSA_65, ml_dsa65, 3309],
  ])('alg %i signs pure ML-DSA with an empty context', async (alg, dsa, length) => {
    const record = { privateKey: base64(SEED), algorithm: alg };
    const signature = new Uint8Array(await signWithPasskey(record, MESSAGE));

    expect(signature).toHaveLength(length);
    expect(dsa.verify(signature, MESSAGE, dsa.keygen(SEED).publicKey)).toBe(true);
  });

  it('signs a record without an algorithm as ES256, in DER', async () => {
    const key = await generatePasskeyKey(ES256);
    const signature = new Uint8Array(
      await signWithPasskey({ privateKey: key.privateKey }, MESSAGE)
    );

    expect(signature[0]).toBe(0x30);
  });

  it.each([-50, -8, 'junk'])('never signs a %s record as ES256', async (algorithm) => {
    const key = await generatePasskeyKey(ES256);

    await expect(
      signWithPasskey({ privateKey: key.privateKey, algorithm }, MESSAGE)
    ).rejects.toThrow(/Unsupported passkey algorithm/);
  });
});
