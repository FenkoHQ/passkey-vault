/**
 * Passkey key pairs, per COSE algorithm. The ceremony code asks for a key or
 * a signature and never touches key encodings itself.
 *
 *   algorithm   privateKey (base64)   publicKey (base64)     signature
 *   ES256 -7    PKCS#8                raw point 04||X||Y     DER ECDSA-Sig-Value
 *   ML-DSA      32-byte seed          FIPS 204 pk            FIPS 204 sig
 *
 * See src/crypto/ml-dsa.ts for where each ML-DSA encoding comes from.
 */

import { arrayBufferToBase64, base64ToUint8Array, uint8ArrayToBase64 } from '../utils/base64';
import { ES256, isMlDsa, passkeyAlgorithm } from '../utils/algorithms';
import { ML_DSA_SEED_BYTES, mlDsaPublicKey, mlDsaSign, mlDsaSpki } from '../crypto/ml-dsa';
import { convertP1363ToDER, mlDsaPublicKeyToCose, rawPublicKeyToCose } from './cbor';

export interface NewPasskeyKey {
  algorithm: number;
  /** Stored as the record's privateKey. */
  privateKey: string;
  /** Stored as the record's publicKey. */
  publicKey: string;
  /** COSE_Key for the attested credential data. */
  cose: Uint8Array;
  /** SubjectPublicKeyInfo DER, for AuthenticatorAttestationResponse.getPublicKey(). */
  spki: ArrayBuffer;
}

function asBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.length);
  copy.set(bytes);
  return copy.buffer;
}

async function generateEs256(): Promise<NewPasskeyKey> {
  const keyPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
    'sign',
    'verify',
  ]);
  const publicKeyRaw = await crypto.subtle.exportKey('raw', keyPair.publicKey);

  return {
    algorithm: ES256,
    privateKey: arrayBufferToBase64(await crypto.subtle.exportKey('pkcs8', keyPair.privateKey)),
    publicKey: arrayBufferToBase64(publicKeyRaw),
    cose: rawPublicKeyToCose(publicKeyRaw),
    spki: await crypto.subtle.exportKey('spki', keyPair.publicKey),
  };
}

function generateMlDsa(algorithm: number): NewPasskeyKey {
  const seed = crypto.getRandomValues(new Uint8Array(ML_DSA_SEED_BYTES));
  const publicKey = mlDsaPublicKey(algorithm, seed);

  return {
    algorithm,
    privateKey: uint8ArrayToBase64(seed),
    publicKey: uint8ArrayToBase64(publicKey),
    cose: mlDsaPublicKeyToCose(algorithm, publicKey),
    spki: asBuffer(mlDsaSpki(algorithm, publicKey)),
  };
}

/** A fresh key pair for a new passkey of this COSE algorithm. */
export async function generatePasskeyKey(algorithm: number): Promise<NewPasskeyKey> {
  if (algorithm === ES256) {
    return generateEs256();
  }
  if (isMlDsa(algorithm)) {
    return generateMlDsa(algorithm);
  }
  throw new Error(`Unsupported passkey algorithm: ${algorithm}`);
}

function decodePrivateKey(privateKey: unknown): Uint8Array {
  if (typeof privateKey !== 'string') {
    throw new Error('Invalid private key format: ' + typeof privateKey);
  }
  if (privateKey.length === 0) {
    throw new Error('Private key is empty');
  }
  try {
    return base64ToUint8Array(privateKey);
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    throw new Error('Invalid base64 encoding for private key: ' + message);
  }
}

/**
 * Sign `authenticatorData || clientDataHash` with a stored passkey, using the
 * record's own algorithm. Returns the signature as WebAuthn carries it.
 */
export async function signWithPasskey(
  record: { privateKey: unknown; algorithm?: unknown },
  message: Uint8Array
): Promise<ArrayBuffer> {
  const algorithm = passkeyAlgorithm(record);
  const keyBytes = decodePrivateKey(record.privateKey);

  if (isMlDsa(algorithm)) {
    return asBuffer(mlDsaSign(algorithm, keyBytes, message));
  }
  if (algorithm !== ES256) {
    throw new Error(`Unsupported passkey algorithm: ${String(record.algorithm)}`);
  }

  const privateKey = await crypto.subtle.importKey(
    'pkcs8',
    asBuffer(keyBytes),
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign']
  );
  const p1363 = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    privateKey,
    asBuffer(message)
  );
  return convertP1363ToDER(p1363);
}
