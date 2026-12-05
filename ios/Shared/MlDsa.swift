import Foundation

enum MlDsaError: Error {
    case unsupportedAlgorithm
    case badSeed
    case badRandomness
}

/// ML-DSA-44 and ML-DSA-65 signing (FIPS 204) for passkeys the extension made.
/// CryptoKit has no ML-DSA-44 and nothing before iOS 26, so this is a direct
/// transcription of the FIPS 204 algorithms, line for line with
/// android/.../MlDsa.java; algorithm numbers below are FIPS 204's.
///
/// Encodings match src/crypto/ml-dsa.ts and come from the same documents:
///   - Private key: the 32-byte seed only (RFC 9964 §4), expanded with
///     ML-DSA.KeyGen_internal (Algorithm 6) on every use.
///   - Signature: pure ML-DSA (Algorithm 2) with an empty context
///     (RFC 9964 §5), hedged, bytes as sigEncode (Algorithm 26) lays them out.
///
/// Checked byte for byte against @noble/post-quantum by ios/Tests/MlDsaKAT
/// with tests/fixtures/ml-dsa-kat.json.
///
///   seed ──SHAKE256──▶ ρ, ρ', K ──▶ Â, s1, s2 ──▶ t1, t0, tr
///   M ──▶ μ = H(tr || 0 || 0 || M) ──▶ rejection loop ──▶ (c̃, z, h)
enum MlDsa {
    // COSE algorithm ids (RFC 9964 §8.1.1).
    static let mlDsa44 = -48
    static let mlDsa65 = -49
    static let seedBytes = 32

    private static let q = 8380417
    private static let n = 256
    // Bits dropped from t (FIPS 204 Table 1).
    private static let d = 13
    // 512th root of unity mod q, and 256^-1 mod q (FIPS 204 §7.5).
    private static let zeta = 1753
    private static let nInverse = 8347681
    private static let zetas = makeZetas()

    private static let rndBytes = 32
    private static let trBytes = 64
    private static let muBytes = 64
    // t1 coefficients: bitlen(q - 1) - d bits.
    private static let t1Bits = 10

    private static let shake128Rate = 168
    private static let shake256Rate = 136

    /// FIPS 204 Table 1 parameter sets.
    private struct Params {
        let k: Int
        let l: Int
        let eta: Int
        let tau: Int
        let beta: Int
        let gamma1: Int
        let gamma2: Int
        let omega: Int
        let cTildeBytes: Int
        let zBits: Int
        let w1Bits: Int

        init(k: Int, l: Int, eta: Int, tau: Int, gamma1: Int, gamma2: Int, omega: Int, lambda: Int) {
            self.k = k
            self.l = l
            self.eta = eta
            self.tau = tau
            self.beta = tau * eta
            self.gamma1 = gamma1
            self.gamma2 = gamma2
            self.omega = omega
            self.cTildeBytes = lambda / 4
            self.zBits = 1 + gamma1.trailingZeroBitCount
            let w1Max = (MlDsa.q - 1) / (2 * gamma2) - 1
            self.w1Bits = Int.bitWidth - w1Max.leadingZeroBitCount
        }
    }

    private static let p44 = Params(k: 4, l: 4, eta: 2, tau: 39, gamma1: 1 << 17,
                                    gamma2: (q - 1) / 88, omega: 80, lambda: 128)
    private static let p65 = Params(k: 6, l: 5, eta: 4, tau: 49, gamma1: 1 << 19,
                                    gamma2: (q - 1) / 32, omega: 55, lambda: 192)

    /// The expanded key: what KeyGen_internal derives from the seed.
    private struct Key {
        var aHat: [[[Int]]] = []
        var s1Hat: [[Int]] = []
        var s2Hat: [[Int]] = []
        var t0Hat: [[Int]] = []
        var k: [UInt8] = []
        var tr: [UInt8] = []
        var publicKey: [UInt8] = []
    }

    static func isMlDsa(_ algorithm: Int) -> Bool {
        algorithm == mlDsa44 || algorithm == mlDsa65
    }

    /// The public key (pkEncode) the seed expands to.
    static func publicKey(algorithm: Int, seed: [UInt8]) throws -> [UInt8] {
        try expand(params(algorithm), seed).publicKey
    }

    /// Hedged pure ML-DSA signature over `message`, empty context.
    static func sign(algorithm: Int, seed: [UInt8], message: [UInt8]) throws -> [UInt8] {
        var generator = SystemRandomNumberGenerator()
        let rnd = (0..<rndBytes).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
        return try sign(algorithm: algorithm, seed: seed, message: message, rnd: rnd)
    }

    /// ML-DSA.Sign (Algorithm 2) with the caller's rnd; tests pin rnd.
    static func sign(algorithm: Int, seed: [UInt8], message: [UInt8], rnd: [UInt8]) throws -> [UInt8] {
        guard rnd.count == rndBytes else { throw MlDsaError.badRandomness }
        let p = try params(algorithm)
        let key = try expand(p, seed)

        // M' = 0 || |ctx| || ctx || M with ctx empty (RFC 9964 §5).
        let mu = shake256(muBytes, key.tr, [0, 0], message)
        return signInternal(p, key, mu, rnd)
    }

    // MARK: - Algorithm 7: ML-DSA.Sign_internal

    private static func signInternal(_ p: Params, _ key: Key, _ mu: [UInt8], _ rnd: [UInt8]) -> [UInt8] {
        let rhoSecond = shake256(64, key.k, rnd, mu)

        var kappa = 0
        while true {
            defer { kappa += p.l }

            // Masking vector y and commitment w = A·y.
            let y = expandMask(p, rhoSecond, kappa)
            let w = multiply(key.aHat, nttAll(y))
            let w1 = w.map { $0.map { highBits(p, $0) } }

            let cTilde = shake256(p.cTildeBytes, mu, w1Encode(p, w1))
            var cHat = sampleInBall(p, cTilde)
            ntt(&cHat)

            // z = y + c·s1 must not leak s1.
            let z = add(y, scale(cHat, key.s1Hat))
            if infNorm(z) >= p.gamma1 - p.beta { continue }

            // w - c·s2 must keep w's high bits.
            let r = subtract(w, scale(cHat, key.s2Hat))
            if lowBitsNorm(p, r) >= p.gamma2 - p.beta { continue }

            // Hints let the verifier recover w1 without t0.
            let ct0 = scale(cHat, key.t0Hat)
            if infNorm(ct0) >= p.gamma2 { continue }
            let r2 = add(r, ct0)
            var hints = [[Bool]](repeating: [Bool](repeating: false, count: n), count: p.k)
            var ones = 0
            for i in 0..<p.k {
                for j in 0..<n where highBits(p, r2[i][j]) != highBits(p, r[i][j]) {
                    hints[i][j] = true
                    ones += 1
                }
            }
            if ones > p.omega { continue }

            return sigEncode(p, cTilde, z, hints)
        }
    }

    // MARK: - Algorithm 6: ML-DSA.KeyGen_internal

    private static func expand(_ p: Params, _ seed: [UInt8]) throws -> Key {
        guard seed.count == seedBytes else { throw MlDsaError.badSeed }
        let expanded = shake256(128, seed, [UInt8(p.k), UInt8(p.l)])
        let rho = Array(expanded[0..<32])
        let rhoPrime = Array(expanded[32..<96])

        var key = Key()
        key.k = Array(expanded[96..<128])
        key.aHat = expandA(p, rho)

        // ExpandS (Algorithm 33): s1 then s2 from one stream of nonces.
        let s1 = (0..<p.l).map { rejBoundedPoly(p.eta, rhoPrime, $0) }
        let s2 = (0..<p.k).map { rejBoundedPoly(p.eta, rhoPrime, $0 + p.l) }
        key.s1Hat = nttAll(s1)
        key.s2Hat = nttAll(s2)

        // t = A·s1 + s2, split into t1 (public) and t0 (secret).
        let t = add(multiply(key.aHat, key.s1Hat), s2)
        var t1 = [[Int]](repeating: [Int](repeating: 0, count: n), count: p.k)
        var t0 = t1
        for i in 0..<p.k {
            for j in 0..<n {
                let low = centered(t[i][j], 1 << d)
                t1[i][j] = (t[i][j] - low) >> d
                t0[i][j] = modQ(low)
            }
        }
        key.t0Hat = nttAll(t0)

        // pkEncode (Algorithm 22): ρ || t1 packed at 10 bits.
        let t1Bytes = n * t1Bits / 8
        var publicKey = [UInt8](repeating: 0, count: 32 + p.k * t1Bytes)
        publicKey.replaceSubrange(0..<32, with: rho)
        for i in 0..<p.k {
            packBits(t1[i], t1Bits, &publicKey, 32 + i * t1Bytes)
        }
        key.publicKey = publicKey
        key.tr = shake256(trBytes, publicKey)
        return key
    }

    private static func params(_ algorithm: Int) throws -> Params {
        if algorithm == mlDsa44 { return p44 }
        if algorithm == mlDsa65 { return p65 }
        throw MlDsaError.unsupportedAlgorithm
    }

    // MARK: - Sampling (Algorithms 29-34)

    /// ExpandA (Algorithm 32): Â[r][s] from ρ || s || r.
    private static func expandA(_ p: Params, _ rho: [UInt8]) -> [[[Int]]] {
        (0..<p.k).map { r in
            (0..<p.l).map { s in rejNttPoly(rho, [UInt8(s), UInt8(r)]) }
        }
    }

    /// RejNTTPoly (Algorithm 30): 23-bit candidates below q, already in NTT form.
    private static func rejNttPoly(_ rho: [UInt8], _ index: [UInt8]) -> [Int] {
        var xof = Shake(rate: shake128Rate, rho, index)
        var a = [Int](repeating: 0, count: n)
        var j = 0
        while j < n {
            let b0 = xof.next()
            let b1 = xof.next()
            let b2 = xof.next() & 0x7f
            let candidate = (b2 << 16) | (b1 << 8) | b0
            if candidate < q {
                a[j] = candidate
                j += 1
            }
        }
        return a
    }

    /// RejBoundedPoly (Algorithm 31): coefficients in [-η, η] from half-bytes.
    private static func rejBoundedPoly(_ eta: Int, _ rho: [UInt8], _ nonce: Int) -> [Int] {
        var xof = Shake(rate: shake256Rate, rho, [UInt8(nonce & 0xff), UInt8(nonce >> 8)])
        var a = [Int](repeating: 0, count: n)
        var j = 0
        while j < n {
            let z = xof.next()
            if let low = halfByte(eta, z & 0x0f) {
                a[j] = modQ(low)
                j += 1
            }
            if let high = halfByte(eta, z >> 4), j < n {
                a[j] = modQ(high)
                j += 1
            }
        }
        return a
    }

    /// CoeffFromHalfByte (Algorithm 15); nil stands for ⊥.
    private static func halfByte(_ eta: Int, _ b: Int) -> Int? {
        if eta == 2 && b < 15 { return 2 - (b % 5) }
        if eta == 4 && b < 9 { return 4 - b }
        return nil
    }

    /// ExpandMask (Algorithm 34): y in (-γ1, γ1] from ρ'' || (κ + r).
    private static func expandMask(_ p: Params, _ rho: [UInt8], _ kappa: Int) -> [[Int]] {
        let bytes = n * p.zBits / 8
        return (0..<p.l).map { r in
            let nonce = kappa + r
            let v = shake256(bytes, rho, [UInt8(nonce & 0xff), UInt8((nonce >> 8) & 0xff)])
            return unpackBits(v, p.zBits).map { modQ(p.gamma1 - $0) }
        }
    }

    /// SampleInBall (Algorithm 29): τ coefficients of ±1 from the whole c̃.
    private static func sampleInBall(_ p: Params, _ cTilde: [UInt8]) -> [Int] {
        var xof = Shake(rate: shake256Rate, cTilde)
        var signs: UInt64 = 0
        for i in 0..<8 {
            signs |= UInt64(xof.next()) << UInt64(8 * i)
        }

        var c = [Int](repeating: 0, count: n)
        for i in (n - p.tau)..<n {
            var j = xof.next()
            while j > i {
                j = xof.next()
            }
            c[i] = c[j]
            c[j] = (signs >> UInt64(i + p.tau - n)) & 1 == 0 ? 1 : q - 1
        }
        return c
    }

    // MARK: - Rounding (Algorithms 35-40)

    /// HighBits of Decompose (Algorithm 36).
    private static func highBits(_ p: Params, _ r: Int) -> Int {
        let low = centered(r, 2 * p.gamma2)
        if r - low == q - 1 { return 0 }
        return (r - low) / (2 * p.gamma2)
    }

    /// ‖LowBits(r)‖∞ over a vector, LowBits per Decompose (Algorithm 36).
    private static func lowBitsNorm(_ p: Params, _ r: [[Int]]) -> Int {
        var maximum = 0
        for poly in r {
            for value in poly {
                var low = centered(value, 2 * p.gamma2)
                if value - low == q - 1 { low -= 1 }
                maximum = max(maximum, abs(low))
            }
        }
        return maximum
    }

    /// r mod± α for r in [0, q): the representative in (-α/2, α/2].
    private static func centered(_ r: Int, _ alpha: Int) -> Int {
        let m = r % alpha
        return m > alpha / 2 ? m - alpha : m
    }

    private static func infNorm(_ v: [[Int]]) -> Int {
        var maximum = 0
        for poly in v {
            for value in poly {
                maximum = max(maximum, value > (q - 1) / 2 ? q - value : value)
            }
        }
        return maximum
    }

    // MARK: - Encoding (Algorithms 16-28)

    /// w1Encode (Algorithm 28).
    private static func w1Encode(_ p: Params, _ w1: [[Int]]) -> [UInt8] {
        let polyBytes = n * p.w1Bits / 8
        var out = [UInt8](repeating: 0, count: p.k * polyBytes)
        for i in 0..<p.k {
            packBits(w1[i], p.w1Bits, &out, i * polyBytes)
        }
        return out
    }

    /// sigEncode (Algorithm 26): c̃ || BitPack(z, γ1 - 1, γ1) || HintBitPack(h).
    private static func sigEncode(_ p: Params, _ cTilde: [UInt8], _ z: [[Int]], _ hints: [[Bool]]) -> [UInt8] {
        let zBytes = n * p.zBits / 8
        var out = [UInt8](repeating: 0, count: p.cTildeBytes + p.l * zBytes + p.omega + p.k)
        out.replaceSubrange(0..<p.cTildeBytes, with: cTilde)

        var offset = p.cTildeBytes
        for i in 0..<p.l {
            let packed = z[i].map { p.gamma1 - ($0 > (q - 1) / 2 ? $0 - q : $0) }
            packBits(packed, p.zBits, &out, offset)
            offset += zBytes
        }

        // HintBitPack (Algorithm 20): hint positions, then running counts.
        var index = 0
        for i in 0..<p.k {
            for j in 0..<n where hints[i][j] {
                out[offset + index] = UInt8(j)
                index += 1
            }
            out[offset + p.omega + i] = UInt8(index)
        }
        return out
    }

    /// SimpleBitPack: 256 values, `bits` each, little-endian bit order.
    private static func packBits(_ values: [Int], _ bits: Int, _ out: inout [UInt8], _ start: Int) {
        var offset = start
        var buffer: UInt64 = 0
        var filled = 0
        for value in values {
            buffer |= UInt64(value) << UInt64(filled)
            filled += bits
            while filled >= 8 {
                out[offset] = UInt8(truncatingIfNeeded: buffer)
                offset += 1
                buffer >>= 8
                filled -= 8
            }
        }
    }

    /// Inverse of packBits.
    private static func unpackBits(_ input: [UInt8], _ bits: Int) -> [Int] {
        var out = [Int](repeating: 0, count: n)
        var offset = 0
        var buffer: UInt64 = 0
        var filled = 0
        let mask: UInt64 = (1 << UInt64(bits)) - 1
        for j in 0..<n {
            while filled < bits {
                buffer |= UInt64(input[offset]) << UInt64(filled)
                offset += 1
                filled += 8
            }
            out[j] = Int(buffer & mask)
            buffer >>= UInt64(bits)
            filled -= bits
        }
        return out
    }

    // MARK: - Arithmetic in R_q and T_q (Algorithms 41-49)

    private static func makeZetas() -> [Int] {
        (0..<n).map { k in
            // ζ^BitRev8(k)
            var exponent = 0
            for bit in 0..<8 where k & (1 << bit) != 0 {
                exponent |= 1 << (7 - bit)
            }
            var value = 1
            for _ in 0..<exponent {
                value = value * zeta % q
            }
            return value
        }
    }

    /// NTT (Algorithm 41), in place.
    private static func ntt(_ w: inout [Int]) {
        var m = 0
        var len = n / 2
        while len >= 1 {
            var start = 0
            while start < n {
                m += 1
                let z = zetas[m]
                for j in start..<(start + len) {
                    let t = z * w[j + len] % q
                    w[j + len] = modQ(w[j] - t)
                    w[j] = modQ(w[j] + t)
                }
                start += 2 * len
            }
            len >>= 1
        }
    }

    /// NTT^-1 (Algorithm 42), in place.
    private static func invNtt(_ w: inout [Int]) {
        var m = n
        var len = 1
        while len < n {
            var start = 0
            while start < n {
                m -= 1
                let z = q - zetas[m]
                for j in start..<(start + len) {
                    let t = w[j]
                    w[j] = modQ(t + w[j + len])
                    w[j + len] = z * modQ(t - w[j + len]) % q
                }
                start += 2 * len
            }
            len <<= 1
        }
        for j in 0..<n {
            w[j] = nInverse * w[j] % q
        }
    }

    private static func nttAll(_ v: [[Int]]) -> [[Int]] {
        v.map { poly in
            var copy = poly
            ntt(&copy)
            return copy
        }
    }

    /// NTT^-1(Â ∘ v̂): the matrix-vector product back in R_q.
    private static func multiply(_ aHat: [[[Int]]], _ vHat: [[Int]]) -> [[Int]] {
        aHat.map { row in
            var acc = [Int](repeating: 0, count: n)
            for s in 0..<vHat.count {
                for j in 0..<n {
                    acc[j] = (acc[j] + row[s][j] * vHat[s][j]) % q
                }
            }
            invNtt(&acc)
            return acc
        }
    }

    /// NTT^-1(ĉ ∘ v̂) per entry.
    private static func scale(_ cHat: [Int], _ vHat: [[Int]]) -> [[Int]] {
        vHat.map { poly in
            var out = (0..<n).map { cHat[$0] * poly[$0] % q }
            invNtt(&out)
            return out
        }
    }

    private static func add(_ a: [[Int]], _ b: [[Int]]) -> [[Int]] {
        zip(a, b).map { x, y in (0..<n).map { modQ(x[$0] + y[$0]) } }
    }

    private static func subtract(_ a: [[Int]], _ b: [[Int]]) -> [[Int]] {
        zip(a, b).map { x, y in (0..<n).map { modQ(x[$0] - y[$0]) } }
    }

    /// Reduce a value in (-2q, 2q) to [0, q).
    private static func modQ(_ value: Int) -> Int {
        let r = value % q
        return r < 0 ? r + q : r
    }

    // MARK: - SHAKE (FIPS 202)

    private static func shake256(_ length: Int, _ parts: [UInt8]...) -> [UInt8] {
        var xof = Shake(rate: shake256Rate, parts)
        return (0..<length).map { _ in UInt8(xof.next()) }
    }

    /// A SHAKE sponge: absorb everything up front, then squeeze byte by byte.
    private struct Shake {
        // SHAKE domain separation and final padding bits (FIPS 202 §6.2, B.2).
        private static let shakePad: UInt64 = 0x1f
        private static let lastBit: UInt64 = 0x80

        private var state = [UInt64](repeating: 0, count: 25)
        private let rate: Int
        private var position = 0

        init(rate: Int, _ parts: [UInt8]...) {
            self.init(rate: rate, parts)
        }

        init(rate: Int, _ parts: [[UInt8]]) {
            self.rate = rate
            for part in parts {
                for byte in part {
                    xorByte(position, UInt64(byte))
                    position += 1
                    if position == rate {
                        Keccak.permute(&state)
                        position = 0
                    }
                }
            }
            xorByte(position, Self.shakePad)
            xorByte(rate - 1, Self.lastBit)
            Keccak.permute(&state)
            position = 0
        }

        mutating func next() -> Int {
            if position == rate {
                Keccak.permute(&state)
                position = 0
            }
            let i = position
            position += 1
            return Int((state[i >> 3] >> UInt64(8 * (i & 7))) & 0xff)
        }

        private mutating func xorByte(_ i: Int, _ value: UInt64) {
            state[i >> 3] ^= value << UInt64(8 * (i & 7))
        }
    }

    /// Keccak-f[1600] (FIPS 202 §3).
    private enum Keccak {
        private static let roundConstants: [UInt64] = [
            0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
            0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
            0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
            0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
            0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
            0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
        ]
        // ρ rotation offsets and π lane order, walked as one cycle from lane 1.
        private static let rotations: [UInt64] = [
            1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
        ]
        private static let lanes = [
            10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
        ]

        private static func rotl(_ x: UInt64, _ by: UInt64) -> UInt64 {
            (x << by) | (x >> (64 - by))
        }

        static func permute(_ st: inout [UInt64]) {
            var bc = [UInt64](repeating: 0, count: 5)
            for constant in roundConstants {
                // θ
                for i in 0..<5 {
                    bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20]
                }
                for i in 0..<5 {
                    let t = bc[(i + 4) % 5] ^ rotl(bc[(i + 1) % 5], 1)
                    for j in stride(from: 0, to: 25, by: 5) {
                        st[j + i] ^= t
                    }
                }

                // ρ and π
                var carry = st[1]
                for i in 0..<24 {
                    let lane = lanes[i]
                    let next = st[lane]
                    st[lane] = rotl(carry, rotations[i])
                    carry = next
                }

                // χ
                for j in stride(from: 0, to: 25, by: 5) {
                    for i in 0..<5 {
                        bc[i] = st[j + i]
                    }
                    for i in 0..<5 {
                        st[j + i] ^= ~bc[(i + 1) % 5] & bc[(i + 2) % 5]
                    }
                }

                // ι
                st[0] ^= constant
            }
        }
    }
}
