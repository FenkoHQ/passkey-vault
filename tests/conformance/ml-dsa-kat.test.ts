/**
 * The ML-DSA known answers the Android signer is held to
 * (android/test/MlDsaSelfTest.java, run by android/test-sync.sh) and the iOS
 * one (ios/Tests/MlDsaKAT/main.swift, run by ios/test-sync.sh) are held to
 * must be what @noble/post-quantum, the extension's signer, produces.
 */

import * as fs from 'fs';
import * as path from 'path';
import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ML_DSA_44, ML_DSA_65 } from '../../src/utils/algorithms';

interface KatCase {
  algorithm: number;
  seed: string;
  message: string;
  rnd: string;
  publicKey: string;
  signature: string;
}

const kat: { cases: KatCase[] } = JSON.parse(
  fs.readFileSync(path.join(__dirname, '../fixtures/ml-dsa-kat.json'), 'utf8')
);

const DSA = { [ML_DSA_44]: ml_dsa44, [ML_DSA_65]: ml_dsa65 } as const;

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString('hex');
const unhex = (value: string) => Uint8Array.from(Buffer.from(value, 'hex'));

describe('ML-DSA known answers', () => {
  it('covers both parameter sets', () => {
    const algorithms = new Set(kat.cases.map((entry) => entry.algorithm));
    expect([...algorithms].sort((a, b) => a - b)).toEqual([ML_DSA_65, ML_DSA_44]);
  });

  it.each(kat.cases)('alg $algorithm, $message.length hex chars', (entry) => {
    const dsa = DSA[entry.algorithm as keyof typeof DSA];
    const { publicKey, secretKey } = dsa.keygen(unhex(entry.seed));
    const signature = dsa.sign(unhex(entry.message), secretKey, { extraEntropy: unhex(entry.rnd) });

    expect(hex(publicKey)).toBe(entry.publicKey);
    expect(hex(signature)).toBe(entry.signature);
    expect(dsa.verify(signature, unhex(entry.message), publicKey)).toBe(true);
  });
});
