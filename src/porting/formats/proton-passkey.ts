/**
 * Proton Pass passkey records.
 *
 * Proton Pass does not export a bare private key. Each passkey's `content` is
 * the record its own authenticator stores:
 *
 *   base64 ──> MessagePack { v: 1, c: <bytes> }
 *                                  └──> MessagePack { key: <COSE key>, cid, rid, ... }
 *                                                     └──> par: [[label, value], ...]
 *
 * The COSE key's parameters carry the curve (-1), the public point (-2, -3)
 * and the private scalar (-4), RFC 9053 §7.1. All three are handed on as a
 * JWK: Firefox imports a private key without its public point, but then
 * cannot export that point, which the vault needs to store.
 */

import {
  arrayBufferToBase64URL,
  decodeBase64Flexible,
  uint8ArrayToBase64,
} from '../../utils/base64';
import type { JwkLike } from '../keys';
import { decodeMsgpack } from '../msgpack';

const RECORD_VERSION = 1;
const KTY_EC2 = 'EC2';
// COSE elliptic curve and key parameter labels (RFC 9053 §7.1).
const COSE_CRV_P256 = 1;
const COSE_EC2_CRV = -1;
const COSE_EC2_X = -2;
const COSE_EC2_Y = -3;
const COSE_EC2_D = -4;
const P256_FIELD_BYTES = 32;
const JWK_KTY_EC = 'EC';
const JWK_CRV_P256 = 'P-256';
// DER SEQUENCE: the first byte of a PKCS#8 key, which older exports may hold.
const DER_SEQUENCE = 0x30;
const MAX_BYTE = 0xff;

type Fields = Record<string, unknown>;

function asFields(value: unknown): Fields | null {
  return value && typeof value === 'object' && !Array.isArray(value) && !ArrayBuffer.isView(value)
    ? (value as Fields)
    : null;
}

/** A byte string, which Proton's serializer writes as a list of numbers. */
function asBytes(value: unknown): Uint8Array | null {
  if (value instanceof Uint8Array) {
    return value;
  }
  if (!Array.isArray(value)) {
    return null;
  }
  const isByte = (item: unknown): item is number =>
    typeof item === 'number' && Number.isInteger(item) && item >= 0 && item <= MAX_BYTE;
  return value.every(isByte) ? Uint8Array.from(value) : null;
}

/** The value of a tagged entry such as { t: 'bytes', c: [...] }, when the tag matches. */
function tagged(value: unknown, tag: string): unknown {
  const fields = asFields(value);
  return fields?.t === tag ? fields.c : undefined;
}

/** The COSE key parameter stored under an integer label. */
function keyParam(key: Fields, label: number): unknown {
  const params = Array.isArray(key.par) ? key.par : [];
  const entry = params.find((item) => Array.isArray(item) && tagged(item[0], 'int') === label);
  return entry?.[1];
}

/** A COSE integer: 16 little-endian bytes. Only small positive values matter here. */
function smallInteger(value: unknown): number | null {
  const inner = asBytes(asFields(tagged(value, 'int'))?.inner);
  if (!inner || inner.length === 0 || inner.slice(1).some((byte) => byte !== 0)) {
    return null;
  }
  return inner[0];
}

function readRecord(bytes: Uint8Array): Fields {
  const wrapper = asFields(decodeMsgpack(bytes));
  if (wrapper?.v !== RECORD_VERSION) {
    throw new Error(`Proton Pass passkey record version ${String(wrapper?.v)} is not supported`);
  }
  const content = asBytes(wrapper.c);
  const record = content && asFields(decodeMsgpack(content));
  const key = record && asFields(record.key);
  if (!key) {
    throw new Error('Proton Pass passkey record holds no key');
  }
  return key;
}

/** A 32-byte P-256 key parameter stored under an integer label. */
function fieldParam(key: Fields, label: number): Uint8Array | null {
  const bytes = asBytes(tagged(keyParam(key, label), 'bytes'));
  return bytes?.length === P256_FIELD_BYTES ? bytes : null;
}

function base64Url(bytes: Uint8Array): string {
  return arrayBufferToBase64URL(Uint8Array.from(bytes).buffer);
}

/**
 * The private key in a Proton Pass passkey's `content`, as a P-256 JWK with
 * its public point. A record without the point yields the bare scalar in
 * base64. A value that already is a PKCS#8 key is returned untouched.
 */
export function protonPrivateKey(content: unknown): unknown {
  if (typeof content !== 'string') {
    return content;
  }

  let bytes: Uint8Array;
  let key: Fields;
  try {
    bytes = new Uint8Array(decodeBase64Flexible(content.trim()));
    if (bytes[0] === DER_SEQUENCE) {
      return content;
    }
    key = readRecord(bytes);
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new Error(`Could not read the Proton Pass passkey record (${reason})`);
  }

  const kty = tagged(key.kty, 'assign');
  const curve = smallInteger(keyParam(key, COSE_EC2_CRV));
  if (kty !== KTY_EC2 || curve !== COSE_CRV_P256) {
    throw new Error(`Proton Pass passkey has a key type the vault cannot import (${String(kty)})`);
  }

  const scalar = fieldParam(key, COSE_EC2_D);
  if (!scalar) {
    throw new Error('Proton Pass passkey record holds no private key');
  }

  const x = fieldParam(key, COSE_EC2_X);
  const y = fieldParam(key, COSE_EC2_Y);
  if (!x || !y) {
    return uint8ArrayToBase64(scalar);
  }
  const jwk: JwkLike = {
    kty: JWK_KTY_EC,
    crv: JWK_CRV_P256,
    d: base64Url(scalar),
    x: base64Url(x),
    y: base64Url(y),
  };
  return jwk;
}
