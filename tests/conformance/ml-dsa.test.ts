/**
 * @jest-environment ./tests/helpers/vault-environment.js
 *
 * ML-DSA passkeys end to end, through the page shim, content script and
 * background. The credential is checked by the strict verifier, whose ML-DSA
 * reading comes from RFC 9964 and RFC 9881 and whose signature check is
 * @noble/post-quantum's verify with the key decoded from the COSE output.
 * SimpleWebAuthn parses the registration too; its ML-DSA signature check
 * needs WebCrypto ML-DSA, which this Node does not have, so sign-in is
 * checked by the strict verifier only.
 */

import { verifyRegistrationResponse } from '@simplewebauthn/server';
import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { setupVault, vaultReady } from '../helpers/harness';
import { outcome } from '../helpers/ceremony';
import { b64url, fromB64url, hex } from '../helpers/bytes';
import {
  ConformanceError,
  verifyAuthentication,
  verifyRegistration,
  type CredentialRecord,
} from '../helpers/rp-verifier';
import {
  authenticationJSON,
  creationOptionsFromJSON,
  registrationJSON,
  requestOptionsFromJSON,
} from '../helpers/options';

const ORIGIN = 'https://example.com';
const RP_ID = 'example.com';

const vault = setupVault('https://example.com/login');

beforeAll(() => vaultReady(vault));
beforeEach(async () => {
  await vault.reset();
  vault.goto('https://example.com/login');
});

const params = (...algs: number[]) => algs.map((alg) => ({ type: 'public-key', alg }));

async function registerWith(algs: number[]) {
  const json = registrationJSON({ pubKeyCredParams: params(...algs) });
  const credential: any = await navigator.credentials.create({
    publicKey: creationOptionsFromJSON(json),
  });
  const record = await verifyRegistration(credential, {
    challenge: fromB64url(json.challenge),
    origin: ORIGIN,
    rpId: RP_ID,
    userId: fromB64url(json.user.id),
    pubKeyCredParams: json.pubKeyCredParams,
  });
  return { json, credential, record };
}

async function signIn(record: CredentialRecord, tamper?: (assertion: any) => void) {
  const json = authenticationJSON({ allowCredentials: [{ type: 'public-key', id: record.id }] });
  const assertion: any = await navigator.credentials.get({
    publicKey: requestOptionsFromJSON(json),
  });
  tamper?.(assertion);
  const result = await verifyAuthentication(assertion, {
    challenge: fromB64url(json.challenge),
    origin: ORIGIN,
    rpId: RP_ID,
    record,
    allowCredentials: [record.rawId],
  });
  record.signCount = result.signCount;
  return result;
}

describe('registration follows the relying party order', () => {
  it.each([
    [[-49, -7], -49],
    [[-48, -8, -7, -257], -48],
    [[-7, -49], -7],
    [[-50, -49, -7], -49],
    [[-8, -257, -49, -48], -49],
  ])('pubKeyCredParams %j yields alg %i', async (algs, expected) => {
    const { credential, record } = await registerWith(algs);
    const [stored] = await vault.passkeys();

    expect(record.algorithm).toBe(expected);
    expect(credential.response.getPublicKeyAlgorithm()).toBe(expected);
    expect(stored.algorithm).toBe(expected);
  });

  it('issues ES256 when the setting turns ML-DSA off', async () => {
    await vault.reset({ webauthn_flags: { mlDsa: 'off' } });

    const { record } = await registerWith([-48, -49, -7]);

    expect(record.algorithm).toBe(-7);
  });

  it('leaves an ML-DSA-only request to the browser when ML-DSA is off', async () => {
    await vault.reset({ webauthn_flags: { mlDsa: 'off' } });
    vault.native.create.mockResolvedValue({ id: 'platform-credential' });

    const json = registrationJSON({ pubKeyCredParams: params(-49) });
    const { value } = await outcome(
      navigator.credentials.create({ publicKey: creationOptionsFromJSON(json) })
    );

    expect((value as any)?.id).toBe('platform-credential');
    expect(vault.user.confirmCreate).not.toHaveBeenCalled();
    expect(await vault.passkeys()).toEqual([]);
  });
});

describe.each([
  ['ML-DSA-44', -48, ml_dsa44],
  ['ML-DSA-65', -49, ml_dsa65],
])('%s', (name, alg, dsa) => {
  it('registers with an AKP key SimpleWebAuthn reads as the same ML-DSA set', async () => {
    const { json, credential, record } = await registerWith([alg, -7]);

    const { value, error } = await outcome(
      verifyRegistrationResponse({
        response: JSON.parse(JSON.stringify(credential)),
        expectedChallenge: json.challenge,
        expectedOrigin: ORIGIN,
        expectedRPID: RP_ID,
        requireUserVerification: false,
        supportedAlgorithmIDs: [alg],
      })
    );

    // SimpleWebAuthn decodes the COSE key and names its parameter set, then
    // refuses to register a key its runtime could not verify sign-ins with.
    if (error) {
      expect(error.message).toBe(`This runtime's WebCrypto.subtle does not support use of ${name}`);
    } else {
      expect(value!.verified).toBe(true);
      expect(hex(value!.registrationInfo!.credential.publicKey)).toBe(hex(record.publicKeyCose));
    }
    expect(record.mlDsaPublicKey).toHaveLength(dsa.lengths.publicKey!);
  });

  it('stores the 32-byte seed and the key type, nothing else', async () => {
    const { record } = await registerWith([alg]);
    const [stored] = await vault.passkeys();
    const seed = Uint8Array.from(Buffer.from(stored.privateKey, 'base64'));

    expect(seed).toHaveLength(32);
    expect(stored.algorithm).toBe(alg);
    expect(hex(dsa.keygen(seed).publicKey)).toBe(hex(record.mlDsaPublicKey!));
    expect(stored.publicKey).toBe(Buffer.from(record.mlDsaPublicKey!).toString('base64'));
  });

  it('signs assertions that verify against the registered COSE key', async () => {
    const { record } = await registerWith([alg, -7]);

    const first = await signIn(record);
    const second = await signIn(record);

    expect(second.signCount).toBeGreaterThan(first.signCount);
  });

  it('fails verification when the signature is altered', async () => {
    const { record } = await registerWith([alg]);

    const result = await outcome(
      signIn(record, (assertion) => {
        new Uint8Array(assertion.response.signature)[10] ^= 0x01;
      })
    );

    expect(result.error).toBeInstanceOf(ConformanceError);
    expect(result.error.issues.join()).toMatch(/ML-DSA signature does not verify/);
  });
});

it('keeps signing an existing ES256 passkey next to an ML-DSA one', async () => {
  const es = await registerWith([-7]);
  const pq = await registerWith([-49]);

  await signIn(es.record);
  await signIn(pq.record);

  expect((await vault.passkeys()).map((p) => p.algorithm).sort()).toEqual([-49, -7]);
});

it('refuses to sign with a key type it does not know, rather than as ES256', async () => {
  const { record } = await registerWith([-7]);
  const [stored] = await vault.passkeys();
  await vault.reset({ passkeys: [{ ...stored, algorithm: -50 }] });

  const { error } = await outcome(signIn(record));

  expect(error).toBeDefined();
  expect(error).not.toBeInstanceOf(ConformanceError);
  expect((await vault.passkeys())[0].counter).toBe(stored.counter);
});
