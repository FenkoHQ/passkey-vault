/** COSE algorithm identifier of ES256 (RFC 9053). */
export const ES256 = -7;

/** COSE algorithm identifiers of ML-DSA (RFC 9964 §8.1.1). ML-DSA-87 (-50) is not issued. */
export const ML_DSA_44 = -48;
export const ML_DSA_65 = -49;

/** Whether new passkeys may be ML-DSA when a relying party asks for it. */
export type MlDsaIssuance = 'on' | 'off';

const PUBLIC_KEY_TYPE = 'public-key';

/**
 * The algorithm for a new passkey: the relying party's first
 * pubKeyCredParams entry the vault can issue, in the RP's order (WebAuthn
 * Level 3 §5.1.3 step 11 keeps that order; CTAP2 picks the first supported).
 * An empty or absent list means the client defaults, ES256 and RS256
 * (§5.1.3 step 10), so ES256. Entries whose type is not "public-key" are
 * skipped. Null when nothing listed is issuable: the RP's server would reject
 * any other key type.
 *
 *   [-49, -7]  -> -49   (ML-DSA-65, the RP's first choice)
 *   [-7, -48]  -> -7    (ES256 first)
 *   [-48, -7] with issuance 'off' -> -7
 *   [-8]       -> null  (EdDSA only: leave it to another authenticator)
 */
export function pickAlgorithm(params: unknown, mlDsa: MlDsaIssuance): number | null {
  if (!Array.isArray(params) || params.length === 0) {
    return ES256;
  }

  const issuable = mlDsa === 'on' ? [ES256, ML_DSA_44, ML_DSA_65] : [ES256];
  for (const entry of params) {
    if (!entry || (entry as { type?: unknown }).type !== PUBLIC_KEY_TYPE) {
      continue;
    }
    const alg = Number((entry as { alg?: unknown }).alg);
    if (issuable.includes(alg)) {
      return alg;
    }
  }
  return null;
}

/**
 * COSE algorithm of a stored passkey. Records written before the field
 * existed carry none and are ES256, the only key type the vault ever issued.
 * A malformed value reads as NaN, which no algorithm matches.
 */
export function passkeyAlgorithm(record: { algorithm?: unknown }): number {
  const value = record.algorithm;
  return value === undefined || value === null ? ES256 : Number(value);
}

/** Whether the algorithm is an ML-DSA parameter set the vault signs with. */
export function isMlDsa(algorithm: number): boolean {
  return algorithm === ML_DSA_44 || algorithm === ML_DSA_65;
}

/** Whether this build can sign with a passkey of this COSE algorithm. */
export function isSupportedAlgorithm(algorithm: number): boolean {
  return algorithm === ES256 || isMlDsa(algorithm);
}
