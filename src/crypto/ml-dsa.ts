/**
 * ML-DSA passkey keys (FIPS 204), via @noble/post-quantum.
 *
 * Encoding choices and where they come from:
 *   - Private key: the 32-byte seed only. RFC 9964 §4: "the priv parameter
 *     MUST be the seed and MUST have a length of 32 bytes"; the expanded key
 *     is rebuilt from it with FIPS 204 ML-DSA.KeyGen_internal on every use.
 *   - Signature: pure ML-DSA (FIPS 204 Algorithm 2) with an empty context.
 *     RFC 9964 §5: "The ctx parameter MUST be the empty string"; §7.2: no
 *     HashML-DSA. Bytes as FIPS 204 §7.2 encodes them, no wrapping.
 *   - SubjectPublicKeyInfo: RFC 9881 §4 (ML-DSA in X.509): the id-ml-dsa-*
 *     OID with parameters absent, the raw public key as the BIT STRING.
 */

import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ML_DSA_44, ML_DSA_65 } from '../utils/algorithms';

export const ML_DSA_SEED_BYTES = 32;

// Last arc of id-ml-dsa-44 / -65 under 2.16.840.1.101.3.4.3 (NIST CSOR, RFC 9881 §2).
const OID_ARC: Record<number, number> = { [ML_DSA_44]: 17, [ML_DSA_65]: 18 };
const OID_PREFIX = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];

function dsaFor(algorithm: number) {
  if (algorithm === ML_DSA_44) {
    return ml_dsa44;
  }
  if (algorithm === ML_DSA_65) {
    return ml_dsa65;
  }
  throw new Error(`Not an ML-DSA algorithm: ${algorithm}`);
}

function checkSeed(seed: Uint8Array): void {
  if (seed.length !== ML_DSA_SEED_BYTES) {
    throw new Error(`ML-DSA seed must be ${ML_DSA_SEED_BYTES} bytes`);
  }
}

/** The public key (FIPS 204 pkEncode) for a seed. */
export function mlDsaPublicKey(algorithm: number, seed: Uint8Array): Uint8Array {
  checkSeed(seed);
  return dsaFor(algorithm).keygen(seed).publicKey;
}

/** Sign `message` with the key the seed expands to. Hedged, empty context. */
export function mlDsaSign(algorithm: number, seed: Uint8Array, message: Uint8Array): Uint8Array {
  checkSeed(seed);
  const dsa = dsaFor(algorithm);
  const { secretKey } = dsa.keygen(seed);
  try {
    return dsa.sign(message, secretKey);
  } finally {
    secretKey.fill(0);
  }
}

/** DER length octets: short form under 128, else 0x82 + two bytes (keys stay under 64 KiB). */
function derLength(length: number): number[] {
  return length < 0x80 ? [length] : [0x82, length >> 8, length & 0xff];
}

/**
 * SubjectPublicKeyInfo DER for an ML-DSA public key (RFC 9881 §4):
 *
 *   SEQUENCE {
 *     SEQUENCE { OBJECT IDENTIFIER id-ml-dsa-NN }   -- parameters absent
 *     BIT STRING { 0 unused bits, pk }
 *   }
 */
export function mlDsaSpki(algorithm: number, publicKey: Uint8Array): Uint8Array {
  const arc = OID_ARC[algorithm];
  if (arc === undefined) {
    throw new Error(`Not an ML-DSA algorithm: ${algorithm}`);
  }

  const oid = [...OID_PREFIX, arc];
  const algorithmId = [0x30, ...derLength(oid.length), ...oid];
  const bitString = [0x03, ...derLength(publicKey.length + 1), 0x00];
  const bodyLength = algorithmId.length + bitString.length + publicKey.length;
  const head = [0x30, ...derLength(bodyLength), ...algorithmId, ...bitString];

  const out = new Uint8Array(head.length + publicKey.length);
  out.set(head, 0);
  out.set(publicKey, head.length);
  return out;
}
