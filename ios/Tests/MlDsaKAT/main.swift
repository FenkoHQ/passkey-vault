import Foundation

// Holds the native ML-DSA signer to @noble/post-quantum's known answers
// (tests/fixtures/ml-dsa-kat.json): same public key, same signature bytes.
// Foundation only, so it also runs on Linux.

func require(_ condition: Bool, _ message: String) {
    if !condition {
        FileHandle.standardError.write(Data("FAIL: \(message)\n".utf8))
        exit(1)
    }
}

func hex(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

func unhex(_ value: String) -> [UInt8] {
    let chars = Array(value.utf8)
    return stride(from: 0, to: chars.count, by: 2).map {
        UInt8(String(decoding: chars[$0..<($0 + 2)], as: UTF8.self), radix: 16)!
    }
}

let url = URL(fileURLWithPath: CommandLine.arguments[1])
let kat = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
let cases = kat["cases"] as! [[String: Any]]

for (i, entry) in cases.enumerated() {
    let algorithm = entry["algorithm"] as! Int
    let seed = unhex(entry["seed"] as! String)
    let label = "case \(i) (alg \(algorithm))"

    require(MlDsa.isMlDsa(algorithm), "\(label): not recognised as ML-DSA")
    let publicKey = try MlDsa.publicKey(algorithm: algorithm, seed: seed)
    require(hex(publicKey) == entry["publicKey"] as! String, "\(label): public key differs")
    let signature = try MlDsa.sign(algorithm: algorithm, seed: seed,
                                   message: unhex(entry["message"] as! String),
                                   rnd: unhex(entry["rnd"] as! String))
    require(hex(signature) == entry["signature"] as! String, "\(label): signature differs")
}

// Hedged signing draws fresh randomness: two signatures differ.
let zeroSeed = [UInt8](repeating: 0, count: MlDsa.seedBytes)
let first = try MlDsa.sign(algorithm: MlDsa.mlDsa65, seed: zeroSeed, message: [1])
let second = try MlDsa.sign(algorithm: MlDsa.mlDsa65, seed: zeroSeed, message: [1])
require(first != second, "hedged signatures repeat")

require(!MlDsa.isMlDsa(-7) && !MlDsa.isMlDsa(-50), "only ML-DSA-44 and -65 are signed")
require((try? MlDsa.sign(algorithm: -50, seed: zeroSeed, message: [])) == nil, "ML-DSA-87 signed")
require((try? MlDsa.sign(algorithm: MlDsa.mlDsa44, seed: [UInt8](repeating: 0, count: 64), message: [])) == nil,
        "64-byte seed accepted")

print("iOS ML-DSA self-test: PASS (\(cases.count) known answers)")
