/**
 * Issue #38: Proton Pass exports a passkey as its own serialized record (a
 * MessagePack wrapper around a COSE key), not as a bare private key, so every
 * one failed with "Unrecognised private key encoding".
 */

import { materialize, parseImport } from '../../src/porting/import';
import { decodeMsgpack } from '../../src/porting/msgpack';
import { decodeBase64Flexible, uint8ArrayToBase64 } from '../../src/utils/base64';

const EMPTY_VAULT = { passkeys: [], totpEntries: [] };
const COSE_P256 = 1;
const COSE_ED25519 = 6;

// Output of Proton's own serializer, from the regression test in its
// open-source passkey library (SERIALIZED_V3).
const PROTON_FIXTURE =
  'gqFj3AHQzIjMo2tlecyGzKNrdHnMgsyhdMymYXNzaWduzKFjzKNFQzLMo2tpZMyTAQIDzKNhbGfMwMyka29wc8yRzILMoXTMo3R4dMyhY8ykc29tZcyjYml2zJMBAgPMo3BhcsyUzJLMgsyhdMyjdHh0zKFjzKVsYWJlbMyCzKF0zKNpbnTMoWPMgcylaW5uZXLM3AAQQMzMzOIBAAAAAAAAAAAAAAAAAMySzILMoXTMo2ludMyhY8zOB1vMzRXMgsyhdMylYXJyYXnMoWPMksyCzKF0zKN0eHTMoWPMp2EgdmFsdWXMgsyhdMylYnl0ZXPMoWPMkwECA8ySzILMoXTMo3R4dMyhY8ysdmFsdWUgaXMgdGFnzILMoXTMo3RhZ8yhY8ySNsyCzKF0zKRib29szKFjzMPMksyCzKF0zKN0eHTMoWPMrHZhbHVlIGlzIG1hcMyCzKF0zKNtYXDMoWPMksySzILMoXTMpWZsb2F0zKFjzMs/zPPMvnbMyMy0OVjMgsyhdMykYm9vbMyhY8zCzJLMgsyhdMyjaW50zKFjzIHMpWlubmVyzNwAEMzMzNsDAAAAAAAAAAAAAAAAAADMgcyhdMykbnVsbMyjY2lkzJUBAgMEBcyjcmlkzKpzb21lX3JwX2lkzKN1aGTMwMyjY250zMDMo2V4dMyBzKtobWFjX3NlY3JldMyCzKxjcmVkX3dpdGhfdXbMlAECAwTMr2NyZWRfd2l0aG91dF91dsyUBQYHCMyjdWRuzLF1c2VyX2Rpc3BsYXlfbmFtZcyidW7MqHVzZXJuYW1loXYB';

type Packable = null | boolean | number | string | Packable[] | { [key: string]: Packable };

/** MessagePack the way Proton's serializer writes it: byte strings as arrays of numbers. */
function pack(value: Packable): number[] {
  if (value === null) {
    return [0xc0];
  }
  if (typeof value === 'boolean') {
    return [value ? 0xc3 : 0xc2];
  }
  if (typeof value === 'number') {
    if (value >= 0) {
      return value < 0x80 ? [value] : [0xcc, value];
    }
    return value >= -32 ? [0x100 + value] : [0xd0, 0x100 + value];
  }
  if (typeof value === 'string') {
    const utf8 = [...new TextEncoder().encode(value)];
    return utf8.length < 32 ? [0xa0 | utf8.length, ...utf8] : [0xd9, utf8.length, ...utf8];
  }
  if (Array.isArray(value)) {
    const head =
      value.length < 16 ? [0x90 | value.length] : [0xdc, value.length >> 8, value.length & 0xff];
    return [...head, ...value.flatMap(pack)];
  }
  const entries = Object.entries(value);
  return [
    0x80 | entries.length,
    ...entries.flatMap(([key, item]) => [...pack(key), ...pack(item)]),
  ];
}

const bytes = (value: string): number[] => [...new Uint8Array(decodeBase64Flexible(value))];

/** A COSE integer as Proton stores it: 16 little-endian bytes. */
const integer = (value: number): Packable => ({
  t: 'int',
  c: { inner: [value, ...new Array(15).fill(0)] },
});

const param = (label: number, value: Packable): Packable => [{ t: 'int', c: label }, value];

/** The `content` field of an exported Proton Pass passkey. */
function protonContent(kty: string, curve: number, jwk: JsonWebKey): string {
  const passkey = {
    key: {
      kty: { t: 'assign', c: kty },
      kid: [],
      alg: { t: 'assign', c: 'ES256' },
      kops: [],
      biv: [],
      par: [
        param(-1, integer(curve)),
        param(-2, { t: 'bytes', c: bytes(jwk.x!) }),
        param(-3, { t: 'bytes', c: bytes(jwk.y!) }),
        param(-4, { t: 'bytes', c: bytes(jwk.d!) }),
      ],
    },
    cid: [1, 2, 3],
    rid: 'github.com',
    uhd: null,
    cnt: null,
    ext: { hmac_secret: null },
    udn: null,
    un: null,
  };
  return uint8ArrayToBase64(new Uint8Array(pack({ c: pack(passkey), v: 1 })));
}

function protonExport(contents: string[]): string {
  const passkeys = contents.map((content, index) => ({
    keyId: `k${index}`,
    content,
    domain: 'github.com',
    rpId: 'github.com',
    userName: 'ali@example.com',
    userDisplayName: 'Ali',
    userHandle: 'dXNlci1oYW5kbGU',
    credentialId: `Y3JlZC1pZA${index}`,
    createTime: 1750000000,
  }));
  const item = {
    data: { metadata: { name: 'GitHub' }, content: { itemUsername: 'ali', passkeys } },
  };
  return JSON.stringify({ version: '1.45.0', vaults: { a: { name: 'Personal', items: [item] } } });
}

let jwk: JsonWebKey;
let rawPublicKey = '';

beforeAll(async () => {
  const pair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ])) as CryptoKeyPair;
  jwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  rawPublicKey = uint8ArrayToBase64(
    new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))
  );
});

describe('decodeMsgpack', () => {
  it("reads what Proton's serializer writes", () => {
    const outer = decodeMsgpack(new Uint8Array(decodeBase64Flexible(PROTON_FIXTURE))) as {
      c: number[];
      v: number;
    };
    const passkey = decodeMsgpack(Uint8Array.from(outer.c)) as Record<string, unknown>;

    expect(outer.v).toBe(1);
    expect(passkey).toMatchObject({
      rid: 'some_rp_id',
      cid: [1, 2, 3, 4, 5],
      un: 'username',
      udn: 'user_display_name',
      key: { kty: { t: 'assign', c: 'EC2' }, kid: [1, 2, 3], alg: null },
    });
  });

  it('refuses a truncated record', () => {
    const whole = new Uint8Array(decodeBase64Flexible(PROTON_FIXTURE));

    expect(() => decodeMsgpack(whole.subarray(0, whole.length - 1))).toThrow();
  });
});

describe('Proton Pass passkeys', () => {
  it('imports the private key from the serialized record', async () => {
    const file = protonExport([protonContent('EC2', COSE_P256, jwk)]);

    const ready = await materialize(parseImport('data.json', file), EMPTY_VAULT);

    expect(ready.warnings).toEqual([]);
    expect(ready.passkeys).toHaveLength(1);
    expect(ready.passkeys[0]).toMatchObject({ rpId: 'github.com', publicKey: rawPublicKey });
  });

  // Firefox imports a private key that lacks its public point but cannot
  // export that point afterwards, so the importer must be handed all three.
  it('hands over the public point with the private key', () => {
    const parsed = parseImport('data.json', protonExport([protonContent('EC2', COSE_P256, jwk)]));

    expect(parsed.passkeys[0].privateKey).toEqual({
      kty: 'EC',
      crv: 'P-256',
      d: jwk.d,
      x: jwk.x,
      y: jwk.y,
    });
  });

  it('skips a key type the vault cannot hold and keeps the rest', async () => {
    const file = protonExport([
      protonContent('OKP', COSE_ED25519, jwk),
      protonContent('EC2', COSE_P256, jwk),
    ]);

    const ready = await materialize(parseImport('data.json', file), EMPTY_VAULT);

    expect(ready.passkeys).toHaveLength(1);
    expect(ready.warnings).toHaveLength(1);
    expect(ready.warnings[0]).toMatch(/GitHub.*key type/);
  });

  it('says so when the record is damaged', async () => {
    const content = protonContent('EC2', COSE_P256, jwk).slice(0, 40);

    const ready = await materialize(parseImport('data.json', protonExport([content])), EMPTY_VAULT);

    expect(ready.passkeys).toHaveLength(0);
    expect(ready.warnings[0]).toMatch(/Proton Pass/);
  });
});
