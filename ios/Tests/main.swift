import Foundation

let suite = "nz.fenko.sync-tests.\(UUID().uuidString)"
let defaults = UserDefaults(suiteName: suite)!
defer { defaults.removePersistentDomain(forName: suite) }
let vault = VaultStore(suiteName: suite)
let record: [String: Any] = [
    "id": "p", "credentialId": "cA", "rpId": "example.com",
    "privateKey": "keep", "publicKey": "keep-public", "createdAt": 1.0,
    "counter": 9, "prfKey": "keep-prf", "updatedAt": 1.0,
]
func json(_ value: Any) -> String {
    String(data: try! JSONSerialization.data(withJSONObject: value), encoding: .utf8)!
}
func require(_ condition: Bool, _ message: String) {
    if !condition { fatalError(message) }
}
defaults.set(json([record]), forKey: "passkeys")
vault.saveSnapshotFromWeb(passkeys: "[]", totp: "[]", syncConfig: "{}", syncDevices: nil, customRelays: nil)
require(vault.loadPasskeys().count == 1, "stale WebView removed native credential")
var stale = record
stale["counter"] = 1
vault.saveSnapshotFromWeb(passkeys: json([stale]), totp: nil, syncConfig: "{}", syncDevices: nil, customRelays: nil)
require(vault.loadPasskeys().first?.counter == 9, "counter rolled back")
let deletion: [String: Any] = ["kind": "passkey", "id": "p", "deletedAt": 2.0]
vault.saveSnapshotFromWeb(passkeys: "[]", totp: nil, syncConfig: json(["deletions": [deletion]]), syncDevices: nil, customRelays: nil)
require(vault.loadPasskeys().isEmpty, "deletion ignored")
vault.saveSnapshotFromWeb(passkeys: json([stale]), totp: nil, syncConfig: "{}", syncDevices: nil, customRelays: nil)
require(vault.loadPasskeys().isEmpty, "stale snapshot resurrected deletion")
var restored = record
restored["updatedAt"] = 3.0
vault.saveSnapshotFromWeb(passkeys: json([restored]), totp: nil, syncConfig: "{}", syncDevices: nil, customRelays: nil)
require(vault.loadPasskeys().count == 1, "restore ignored")
var signed = vault.loadPasskeys()[0]
signed.counter += 1
vault.upsert(signed)
let result = vault.loadPasskeys()[0].toJSON()
require(result["prfKey"] as? String == "keep-prf", "native sign discarded PRF key")
require(result["updatedAt"] as? Double == 3.0, "native sign discarded restore revision")
// Sync v5 fields ride through a native sign (read, bump counter, write).
var v5 = restored
v5["algorithm"] = -7
v5["hlc"] = "000000000003-0001-dev"
defaults.set(json([v5]), forKey: "passkeys")
var signing = vault.loadPasskeys()[0]
signing.counter += 1
vault.upsert(signing)
let signedV5 = vault.loadPasskeys()[0].toJSON()
require(signedV5["algorithm"] as? Int == -7, "native sign dropped the key type")
require(signedV5["hlc"] as? String == "000000000003-0001-dev", "native sign dropped the clock")
// The native signer has ES256, ML-DSA-44 and ML-DSA-65; other key types are skipped.
require(PasskeyRecord.fromJSON(record)!.coseAlgorithm == -7, "legacy record must sign as ES256")
var nullType = record
nullType["algorithm"] = NSNull()
require(PasskeyRecord.fromJSON(nullType)!.coseAlgorithm == -7, "null key type is ES256")
for signable in [-7, -48, -49] {
    var typed = record
    typed["algorithm"] = signable
    let parsed = PasskeyRecord.fromJSON(typed)!
    require(parsed.isSignable && parsed.coseAlgorithm == signable, "signable record rejected: \(signable)")
}
for other in [-50, -8, "x", true, -48.5] as [Any] {
    var typed = record
    typed["algorithm"] = other
    require(!PasskeyRecord.fromJSON(typed)!.isSignable, "unsupported record would be signed: \(other)")
}
var a = restored
a["updatedAt"] = 4.5
a["label"] = "a"
var z = a
z["label"] = "z"
for pair in [[a, z], [z, a]] {
    defaults.set(json([pair[0]]), forKey: "passkeys")
    vault.saveSnapshotFromWeb(passkeys: json([pair[1]]), totp: nil, syncConfig: "{}", syncDevices: nil, customRelays: nil)
    require(vault.loadPasskeys()[0].toJSON()["label"] as? String == "z", "equal revision depends on arrival order")
}
vault.saveSnapshotFromWeb(passkeys: "[]", totp: nil, syncConfig: "{\"resetVault\":true}", syncDevices: nil, customRelays: nil)
require(vault.loadPasskeys().count == 1, "config must not reset the vault")
vault.resetVault()
require(vault.loadPasskeys().isEmpty, "explicit reset failed")
let fixtureData = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
let fixtures = try JSONSerialization.jsonObject(with: fixtureData) as! [[String: Any]]
for fixture in fixtures {
    for first in ["local", "remote"] {
        vault.resetVault()
        let second = first == "local" ? "remote" : "local"
        vault.saveSnapshotFromWeb(passkeys: json([fixture[first]!]), totp: nil, syncConfig: "{}", syncDevices: nil, customRelays: nil)
        vault.saveSnapshotFromWeb(passkeys: json([fixture[second]!]), totp: nil, syncConfig: "{}", syncDevices: nil, customRelays: nil)
        let winner = vault.loadPasskeys()[0].toJSON()
        require(winner["label"] as? String == fixture["winner"] as? String, fixture["name"] as! String)
        require(winner["counter"] as? Int == fixture["counter"] as? Int, "fixture counter floor")
        if let expected = fixture["backupEligible"] as? Bool {
            require(winner["backupEligible"] as? Bool == expected, "fixture backup flags")
        }
        if let expected = fixture["algorithm"] as? Int {
            require(winner["algorithm"] as? Int == expected, "fixture key type")
        }
    }
}
let idFixturesURL = URL(fileURLWithPath: CommandLine.arguments[1])
    .deletingLastPathComponent().appendingPathComponent("credential-id-fixtures.json")
let idFixtures = try JSONSerialization.jsonObject(with: Data(contentsOf: idFixturesURL)) as! [[String: String]]
for fixture in idFixtures {
    let stored = fixture["stored"]!, expected = fixture["credentialId"]!
    require(StoredCredentialID.credentialId(stored) == expected, fixture["name"]!)
    var imported = record
    imported["id"] = stored
    imported["credentialId"] = stored
    let passkey = PasskeyRecord.fromJSON(imported)!
    require(passkey.credentialId == expected && passkey.id == stored, "load must decode \(fixture["name"]!)")
    vault.resetVault()
    defaults.set(json([imported]), forKey: "passkeys")
    require(vault.findPasskey(credentialId: expected)?.id == stored, "lookup by decoded ID: \(fixture["name"]!)")
}
// A record unshared from every chain leaves; the web app owns the drop list.
vault.resetVault()
vault.saveSnapshotFromWeb(passkeys: json([record]), totp: nil, syncConfig: "{}", syncDevices: nil, customRelays: nil)
let drop: [String: Any] = ["kind": "passkey", "id": "p", "deletedAt": 9.0]
vault.saveSnapshotFromWeb(passkeys: json([record]), totp: nil, syncConfig: json(["drops": [drop]]), syncDevices: nil, customRelays: nil)
require(vault.loadPasskeys().isEmpty, "dropped passkey stayed")
let keptConfig = try JSONSerialization.jsonObject(with: Data(defaults.string(forKey: "sync_config")!.utf8)) as! [String: Any]
require((keptConfig["deletions"] as? [Any])?.isEmpty == true, "drop became a deletion")
vault.saveSnapshotFromWeb(passkeys: json([record]), totp: nil, syncConfig: json(["drops": [Any]()]), syncDevices: nil, customRelays: nil)
require(vault.loadPasskeys().count == 1, "shared-again passkey stayed out")
print("iOS native snapshot merge: PASS")
