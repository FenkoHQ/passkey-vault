package nz.fenko.passkeyvault;

import java.security.SecureRandom;

/**
 * ML-DSA-44 and ML-DSA-65 signing (FIPS 204) for passkeys the extension made.
 * Android has no ML-DSA provider at minSdk 29 and the app has no
 * dependencies, so this is a direct transcription of the FIPS 204
 * algorithms; algorithm numbers below are FIPS 204's.
 *
 * Encodings match src/crypto/ml-dsa.ts and come from the same documents:
 *   - Private key: the 32-byte seed only (RFC 9964 §4), expanded with
 *     ML-DSA.KeyGen_internal (Algorithm 6) on every use.
 *   - Signature: pure ML-DSA (Algorithm 2) with an empty context
 *     (RFC 9964 §5), hedged, bytes as sigEncode (Algorithm 26) lays them out.
 *
 * Checked byte for byte against @noble/post-quantum by
 * android/test/MlDsaSelfTest.java with tests/fixtures/ml-dsa-kat.json.
 *
 *   seed ──SHAKE256──▶ ρ, ρ', K ──▶ Â, s1, s2 ──▶ t1, t0, tr
 *   M ──▶ μ = H(tr || 0 || 0 || M) ──▶ rejection loop ──▶ (c̃, z, h)
 */
final class MlDsa {
    // COSE algorithm ids (RFC 9964 §8.1.1).
    static final int ML_DSA_44 = -48;
    static final int ML_DSA_65 = -49;
    static final int SEED_BYTES = 32;

    private static final SecureRandom RANDOM = new SecureRandom();

    private static final int Q = 8380417;
    private static final int N = 256;
    // Bits dropped from t (FIPS 204 Table 1).
    private static final int D = 13;
    // 512th root of unity mod q, and 256^-1 mod q (FIPS 204 §7.5).
    private static final int ZETA = 1753;
    private static final int N_INV = 8347681;
    private static final int[] ZETAS = zetas();

    private static final int RND_BYTES = 32;
    private static final int TR_BYTES = 64;
    private static final int MU_BYTES = 64;
    // t1 coefficients: bitlen(q - 1) - d bits.
    private static final int T1_BITS = 10;

    private static final int SHAKE128_RATE = 168;
    private static final int SHAKE256_RATE = 136;

    /** FIPS 204 Table 1 parameter sets. */
    private static final class Params {
        final int k;
        final int l;
        final int eta;
        final int tau;
        final int beta;
        final int gamma1;
        final int gamma2;
        final int omega;
        final int cTildeBytes;
        final int zBits;
        final int w1Bits;

        Params(int k, int l, int eta, int tau, int gamma1, int gamma2, int omega, int lambda) {
            this.k = k;
            this.l = l;
            this.eta = eta;
            this.tau = tau;
            this.beta = tau * eta;
            this.gamma1 = gamma1;
            this.gamma2 = gamma2;
            this.omega = omega;
            this.cTildeBytes = lambda / 4;
            this.zBits = 1 + Integer.numberOfTrailingZeros(gamma1);
            this.w1Bits = 32 - Integer.numberOfLeadingZeros((Q - 1) / (2 * gamma2) - 1);
        }
    }

    private static final Params P44 = new Params(4, 4, 2, 39, 1 << 17, (Q - 1) / 88, 80, 128);
    private static final Params P65 = new Params(6, 5, 4, 49, 1 << 19, (Q - 1) / 32, 55, 192);

    /** The expanded key: what KeyGen_internal derives from the seed. */
    private static final class Key {
        int[][][] aHat;
        int[][] s1Hat;
        int[][] s2Hat;
        int[][] t0Hat;
        byte[] k;
        byte[] tr;
        byte[] publicKey;
    }

    private MlDsa() {}

    static boolean isMlDsa(int algorithm) {
        return algorithm == ML_DSA_44 || algorithm == ML_DSA_65;
    }

    /** The public key (pkEncode) the seed expands to. */
    static byte[] publicKey(int algorithm, byte[] seed) {
        return expand(params(algorithm), seed).publicKey;
    }

    /** Hedged pure ML-DSA signature over `message`, empty context. */
    static byte[] sign(int algorithm, byte[] seed, byte[] message) {
        byte[] rnd = new byte[RND_BYTES];
        RANDOM.nextBytes(rnd);
        return sign(algorithm, seed, message, rnd);
    }

    /** ML-DSA.Sign (Algorithm 2) with the caller's rnd; tests pin rnd. */
    static byte[] sign(int algorithm, byte[] seed, byte[] message, byte[] rnd) {
        if (rnd.length != RND_BYTES) {
            throw new IllegalArgumentException("ML-DSA rnd must be 32 bytes");
        }
        Params p = params(algorithm);
        Key key = expand(p, seed);

        // M' = 0 || |ctx| || ctx || M with ctx empty (RFC 9964 §5).
        byte[] mu = shake256(MU_BYTES, key.tr, new byte[] {0, 0}, message);
        return signInternal(p, key, mu, rnd);
    }

    // ---- Algorithm 7: ML-DSA.Sign_internal ----

    private static byte[] signInternal(Params p, Key key, byte[] mu, byte[] rnd) {
        byte[] rhoSecond = shake256(64, key.k, rnd, mu);

        for (int kappa = 0; ; kappa += p.l) {
            // Masking vector y and commitment w = A·y.
            int[][] y = expandMask(p, rhoSecond, kappa);
            int[][] w = multiply(key.aHat, nttAll(y));
            int[][] w1 = new int[p.k][N];
            for (int i = 0; i < p.k; i++) {
                for (int j = 0; j < N; j++) {
                    w1[i][j] = highBits(p, w[i][j]);
                }
            }

            byte[] cTilde = shake256(p.cTildeBytes, mu, w1Encode(p, w1));
            int[] cHat = sampleInBall(p, cTilde);
            ntt(cHat);

            // z = y + c·s1 must not leak s1.
            int[][] z = add(y, scale(cHat, key.s1Hat));
            if (infNorm(z) >= p.gamma1 - p.beta) {
                continue;
            }

            // w - c·s2 must keep w's high bits.
            int[][] r = subtract(w, scale(cHat, key.s2Hat));
            if (lowBitsNorm(p, r) >= p.gamma2 - p.beta) {
                continue;
            }

            // Hints let the verifier recover w1 without t0.
            int[][] ct0 = scale(cHat, key.t0Hat);
            if (infNorm(ct0) >= p.gamma2) {
                continue;
            }
            int[][] r2 = add(r, ct0);
            boolean[][] hints = new boolean[p.k][N];
            int ones = 0;
            for (int i = 0; i < p.k; i++) {
                for (int j = 0; j < N; j++) {
                    hints[i][j] = highBits(p, r2[i][j]) != highBits(p, r[i][j]);
                    if (hints[i][j]) {
                        ones++;
                    }
                }
            }
            if (ones > p.omega) {
                continue;
            }

            return sigEncode(p, cTilde, z, hints);
        }
    }

    // ---- Algorithm 6: ML-DSA.KeyGen_internal ----

    private static Key expand(Params p, byte[] seed) {
        if (seed == null || seed.length != SEED_BYTES) {
            throw new IllegalArgumentException("ML-DSA seed must be 32 bytes");
        }
        byte[] expanded = shake256(128, seed, new byte[] {(byte) p.k, (byte) p.l});
        byte[] rho = slice(expanded, 0, 32);
        byte[] rhoPrime = slice(expanded, 32, 64);

        Key key = new Key();
        key.k = slice(expanded, 96, 32);
        key.aHat = expandA(p, rho);

        // ExpandS (Algorithm 33): s1 then s2 from one stream of nonces.
        int[][] s1 = new int[p.l][];
        int[][] s2 = new int[p.k][];
        for (int r = 0; r < p.l; r++) {
            s1[r] = rejBoundedPoly(p.eta, rhoPrime, r);
        }
        for (int r = 0; r < p.k; r++) {
            s2[r] = rejBoundedPoly(p.eta, rhoPrime, r + p.l);
        }
        key.s1Hat = nttAll(s1);
        key.s2Hat = nttAll(s2);

        // t = A·s1 + s2, split into t1 (public) and t0 (secret).
        int[][] t = add(multiply(key.aHat, key.s1Hat), s2);
        int[][] t1 = new int[p.k][N];
        int[][] t0 = new int[p.k][N];
        for (int i = 0; i < p.k; i++) {
            for (int j = 0; j < N; j++) {
                int low = centered(t[i][j], 1 << D);
                t1[i][j] = (t[i][j] - low) >> D;
                t0[i][j] = modQ(low);
            }
        }
        key.t0Hat = nttAll(t0);

        // pkEncode (Algorithm 22): ρ || t1 packed at 10 bits.
        int t1Bytes = N * T1_BITS / 8;
        key.publicKey = new byte[32 + p.k * t1Bytes];
        System.arraycopy(rho, 0, key.publicKey, 0, 32);
        for (int i = 0; i < p.k; i++) {
            packBits(t1[i], T1_BITS, key.publicKey, 32 + i * t1Bytes);
        }
        key.tr = shake256(TR_BYTES, key.publicKey);
        return key;
    }

    private static Params params(int algorithm) {
        if (algorithm == ML_DSA_44) {
            return P44;
        }
        if (algorithm == ML_DSA_65) {
            return P65;
        }
        throw new IllegalArgumentException("Not an ML-DSA algorithm: " + algorithm);
    }

    // ---- Sampling (Algorithms 29-34) ----

    /** ExpandA (Algorithm 32): Â[r][s] from ρ || s || r. */
    private static int[][][] expandA(Params p, byte[] rho) {
        int[][][] a = new int[p.k][p.l][];
        for (int r = 0; r < p.k; r++) {
            for (int s = 0; s < p.l; s++) {
                a[r][s] = rejNttPoly(rho, new byte[] {(byte) s, (byte) r});
            }
        }
        return a;
    }

    /** RejNTTPoly (Algorithm 30): 23-bit candidates below q, already in NTT form. */
    private static int[] rejNttPoly(byte[] rho, byte[] index) {
        Shake xof = new Shake(SHAKE128_RATE, rho, index);
        int[] a = new int[N];
        int j = 0;
        while (j < N) {
            int b0 = xof.next();
            int b1 = xof.next();
            int b2 = xof.next() & 0x7f;
            int candidate = (b2 << 16) | (b1 << 8) | b0;
            if (candidate < Q) {
                a[j++] = candidate;
            }
        }
        return a;
    }

    /** RejBoundedPoly (Algorithm 31): coefficients in [-η, η] from half-bytes. */
    private static int[] rejBoundedPoly(int eta, byte[] rho, int nonce) {
        Shake xof = new Shake(SHAKE256_RATE, rho, new byte[] {(byte) nonce, (byte) (nonce >> 8)});
        int[] a = new int[N];
        int j = 0;
        while (j < N) {
            int z = xof.next();
            int low = halfByte(eta, z & 0x0f);
            int high = halfByte(eta, z >> 4);
            if (low != Integer.MIN_VALUE) {
                a[j++] = modQ(low);
            }
            if (high != Integer.MIN_VALUE && j < N) {
                a[j++] = modQ(high);
            }
        }
        return a;
    }

    /** CoeffFromHalfByte (Algorithm 15); MIN_VALUE stands for ⊥. */
    private static int halfByte(int eta, int b) {
        if (eta == 2 && b < 15) {
            return 2 - (b % 5);
        }
        if (eta == 4 && b < 9) {
            return 4 - b;
        }
        return Integer.MIN_VALUE;
    }

    /** ExpandMask (Algorithm 34): y in (-γ1, γ1] from ρ'' || (κ + r). */
    private static int[][] expandMask(Params p, byte[] rho, int kappa) {
        int[][] y = new int[p.l][];
        int bytes = N * p.zBits / 8;
        for (int r = 0; r < p.l; r++) {
            int nonce = kappa + r;
            byte[] v = shake256(bytes, rho, new byte[] {(byte) nonce, (byte) (nonce >> 8)});
            int[] w = unpackBits(v, 0, p.zBits);
            for (int j = 0; j < N; j++) {
                w[j] = modQ(p.gamma1 - w[j]);
            }
            y[r] = w;
        }
        return y;
    }

    /** SampleInBall (Algorithm 29): τ coefficients of ±1 from the whole c̃. */
    private static int[] sampleInBall(Params p, byte[] cTilde) {
        Shake xof = new Shake(SHAKE256_RATE, cTilde);
        long signs = 0;
        for (int i = 0; i < 8; i++) {
            signs |= ((long) xof.next()) << (8 * i);
        }

        int[] c = new int[N];
        for (int i = N - p.tau; i < N; i++) {
            int j;
            do {
                j = xof.next();
            } while (j > i);
            c[i] = c[j];
            c[j] = ((signs >>> (i + p.tau - N)) & 1) == 0 ? 1 : Q - 1;
        }
        return c;
    }

    // ---- Rounding (Algorithms 35-40) ----

    /** HighBits of Decompose (Algorithm 36). */
    private static int highBits(Params p, int r) {
        int low = centered(r, 2 * p.gamma2);
        if (r - low == Q - 1) {
            return 0;
        }
        return (r - low) / (2 * p.gamma2);
    }

    /** ‖LowBits(r)‖∞ over a vector, LowBits per Decompose (Algorithm 36). */
    private static int lowBitsNorm(Params p, int[][] r) {
        int max = 0;
        for (int[] poly : r) {
            for (int value : poly) {
                int low = centered(value, 2 * p.gamma2);
                if (value - low == Q - 1) {
                    low -= 1;
                }
                max = Math.max(max, Math.abs(low));
            }
        }
        return max;
    }

    /** r mod± α for r in [0, q): the representative in (-α/2, α/2]. */
    private static int centered(int r, int alpha) {
        int m = r % alpha;
        return m > alpha / 2 ? m - alpha : m;
    }

    private static int infNorm(int[][] v) {
        int max = 0;
        for (int[] poly : v) {
            for (int value : poly) {
                max = Math.max(max, value > (Q - 1) / 2 ? Q - value : value);
            }
        }
        return max;
    }

    // ---- Encoding (Algorithms 16-28) ----

    /** w1Encode (Algorithm 28). */
    private static byte[] w1Encode(Params p, int[][] w1) {
        int polyBytes = N * p.w1Bits / 8;
        byte[] out = new byte[p.k * polyBytes];
        for (int i = 0; i < p.k; i++) {
            packBits(w1[i], p.w1Bits, out, i * polyBytes);
        }
        return out;
    }

    /** sigEncode (Algorithm 26): c̃ || BitPack(z, γ1 - 1, γ1) || HintBitPack(h). */
    private static byte[] sigEncode(Params p, byte[] cTilde, int[][] z, boolean[][] hints) {
        int zBytes = N * p.zBits / 8;
        byte[] out = new byte[p.cTildeBytes + p.l * zBytes + p.omega + p.k];
        System.arraycopy(cTilde, 0, out, 0, p.cTildeBytes);

        int offset = p.cTildeBytes;
        int[] packed = new int[N];
        for (int i = 0; i < p.l; i++) {
            for (int j = 0; j < N; j++) {
                int value = z[i][j] > (Q - 1) / 2 ? z[i][j] - Q : z[i][j];
                packed[j] = p.gamma1 - value;
            }
            packBits(packed, p.zBits, out, offset);
            offset += zBytes;
        }

        // HintBitPack (Algorithm 20): hint positions, then running counts.
        int index = 0;
        for (int i = 0; i < p.k; i++) {
            for (int j = 0; j < N; j++) {
                if (hints[i][j]) {
                    out[offset + index++] = (byte) j;
                }
            }
            out[offset + p.omega + i] = (byte) index;
        }
        return out;
    }

    /** SimpleBitPack: 256 values, `bits` each, little-endian bit order. */
    private static void packBits(int[] values, int bits, byte[] out, int offset) {
        long buffer = 0;
        int filled = 0;
        for (int value : values) {
            buffer |= ((long) value) << filled;
            filled += bits;
            while (filled >= 8) {
                out[offset++] = (byte) buffer;
                buffer >>>= 8;
                filled -= 8;
            }
        }
    }

    /** Inverse of packBits. */
    private static int[] unpackBits(byte[] in, int offset, int bits) {
        int[] out = new int[N];
        long buffer = 0;
        int filled = 0;
        int mask = (1 << bits) - 1;
        for (int j = 0; j < N; j++) {
            while (filled < bits) {
                buffer |= ((long) (in[offset++] & 0xff)) << filled;
                filled += 8;
            }
            out[j] = (int) (buffer & mask);
            buffer >>>= bits;
            filled -= bits;
        }
        return out;
    }

    // ---- Arithmetic in R_q and T_q (Algorithms 41-49) ----

    private static int[] zetas() {
        int[] out = new int[N];
        for (int k = 0; k < N; k++) {
            int exponent = Integer.reverse(k) >>> 24;
            long value = 1;
            for (int e = 0; e < exponent; e++) {
                value = value * ZETA % Q;
            }
            out[k] = (int) value;
        }
        return out;
    }

    /** NTT (Algorithm 41), in place. */
    private static void ntt(int[] w) {
        int m = 0;
        for (int len = N / 2; len >= 1; len >>= 1) {
            for (int start = 0; start < N; start += 2 * len) {
                long zeta = ZETAS[++m];
                for (int j = start; j < start + len; j++) {
                    int t = (int) (zeta * w[j + len] % Q);
                    w[j + len] = modQ(w[j] - t);
                    w[j] = modQ(w[j] + t);
                }
            }
        }
    }

    /** NTT^-1 (Algorithm 42), in place. */
    private static void invNtt(int[] w) {
        int m = N;
        for (int len = 1; len < N; len <<= 1) {
            for (int start = 0; start < N; start += 2 * len) {
                long zeta = Q - ZETAS[--m];
                for (int j = start; j < start + len; j++) {
                    int t = w[j];
                    w[j] = modQ(t + w[j + len]);
                    w[j + len] = (int) (zeta * modQ(t - w[j + len]) % Q);
                }
            }
        }
        for (int j = 0; j < N; j++) {
            w[j] = (int) ((long) N_INV * w[j] % Q);
        }
    }

    private static int[][] nttAll(int[][] v) {
        int[][] out = new int[v.length][];
        for (int i = 0; i < v.length; i++) {
            out[i] = v[i].clone();
            ntt(out[i]);
        }
        return out;
    }

    /** NTT^-1(Â ∘ v̂): the matrix-vector product back in R_q. */
    private static int[][] multiply(int[][][] aHat, int[][] vHat) {
        int[][] out = new int[aHat.length][N];
        for (int i = 0; i < aHat.length; i++) {
            for (int s = 0; s < vHat.length; s++) {
                for (int j = 0; j < N; j++) {
                    out[i][j] = (int) ((out[i][j] + (long) aHat[i][s][j] * vHat[s][j]) % Q);
                }
            }
            invNtt(out[i]);
        }
        return out;
    }

    /** NTT^-1(ĉ ∘ v̂) per entry. */
    private static int[][] scale(int[] cHat, int[][] vHat) {
        int[][] out = new int[vHat.length][N];
        for (int i = 0; i < vHat.length; i++) {
            for (int j = 0; j < N; j++) {
                out[i][j] = (int) ((long) cHat[j] * vHat[i][j] % Q);
            }
            invNtt(out[i]);
        }
        return out;
    }

    private static int[][] add(int[][] a, int[][] b) {
        int[][] out = new int[a.length][N];
        for (int i = 0; i < a.length; i++) {
            for (int j = 0; j < N; j++) {
                out[i][j] = modQ(a[i][j] + b[i][j]);
            }
        }
        return out;
    }

    private static int[][] subtract(int[][] a, int[][] b) {
        int[][] out = new int[a.length][N];
        for (int i = 0; i < a.length; i++) {
            for (int j = 0; j < N; j++) {
                out[i][j] = modQ(a[i][j] - b[i][j]);
            }
        }
        return out;
    }

    /** Reduce a value in (-2q, 2q) to [0, q). */
    private static int modQ(int value) {
        int r = value % Q;
        return r < 0 ? r + Q : r;
    }

    // ---- SHAKE (FIPS 202) ----

    private static byte[] shake256(int length, byte[]... parts) {
        byte[] out = new byte[length];
        Shake xof = new Shake(SHAKE256_RATE, parts);
        for (int i = 0; i < length; i++) {
            out[i] = (byte) xof.next();
        }
        return out;
    }

    private static byte[] slice(byte[] input, int offset, int length) {
        byte[] out = new byte[length];
        System.arraycopy(input, offset, out, 0, length);
        return out;
    }

    /** A SHAKE sponge: absorb everything up front, then squeeze byte by byte. */
    private static final class Shake {
        // SHAKE domain separation and final padding bits (FIPS 202 §6.2, B.2).
        private static final int SHAKE_PAD = 0x1f;
        private static final int LAST_BIT = 0x80;

        private final long[] state = new long[25];
        private final int rate;
        private int position;

        Shake(int rate, byte[]... parts) {
            this.rate = rate;
            for (byte[] part : parts) {
                for (byte b : part) {
                    xorByte(position++, b & 0xff);
                    if (position == rate) {
                        Keccak.permute(state);
                        position = 0;
                    }
                }
            }
            xorByte(position, SHAKE_PAD);
            xorByte(rate - 1, LAST_BIT);
            Keccak.permute(state);
            position = 0;
        }

        int next() {
            if (position == rate) {
                Keccak.permute(state);
                position = 0;
            }
            int i = position++;
            return (int) (state[i >> 3] >>> (8 * (i & 7))) & 0xff;
        }

        private void xorByte(int i, int value) {
            state[i >> 3] ^= ((long) value) << (8 * (i & 7));
        }
    }

    /** Keccak-f[1600] (FIPS 202 §3). */
    private static final class Keccak {
        private static final long[] ROUND_CONSTANTS = {
            0x0000000000000001L, 0x0000000000008082L, 0x800000000000808aL, 0x8000000080008000L,
            0x000000000000808bL, 0x0000000080000001L, 0x8000000080008081L, 0x8000000000008009L,
            0x000000000000008aL, 0x0000000000000088L, 0x0000000080008009L, 0x000000008000000aL,
            0x000000008000808bL, 0x800000000000008bL, 0x8000000000008089L, 0x8000000000008003L,
            0x8000000000008002L, 0x8000000000000080L, 0x000000000000800aL, 0x800000008000000aL,
            0x8000000080008081L, 0x8000000000008080L, 0x0000000080000001L, 0x8000000080008008L,
        };
        // ρ rotation offsets and π lane order, walked as one cycle from lane 1.
        private static final int[] ROTATIONS = {
            1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
        };
        private static final int[] LANES = {
            10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
        };

        static void permute(long[] st) {
            long[] bc = new long[5];
            for (long constant : ROUND_CONSTANTS) {
                // θ
                for (int i = 0; i < 5; i++) {
                    bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
                }
                for (int i = 0; i < 5; i++) {
                    long t = bc[(i + 4) % 5] ^ Long.rotateLeft(bc[(i + 1) % 5], 1);
                    for (int j = 0; j < 25; j += 5) {
                        st[j + i] ^= t;
                    }
                }

                // ρ and π
                long carry = st[1];
                for (int i = 0; i < 24; i++) {
                    int lane = LANES[i];
                    long next = st[lane];
                    st[lane] = Long.rotateLeft(carry, ROTATIONS[i]);
                    carry = next;
                }

                // χ
                for (int j = 0; j < 25; j += 5) {
                    for (int i = 0; i < 5; i++) {
                        bc[i] = st[j + i];
                    }
                    for (int i = 0; i < 5; i++) {
                        st[j + i] ^= ~bc[(i + 1) % 5] & bc[(i + 2) % 5];
                    }
                }

                // ι
                st[0] ^= constant;
            }
        }
    }
}
