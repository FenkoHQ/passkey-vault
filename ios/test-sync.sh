#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$(mktemp -d "${TMPDIR:-/tmp}/vault-ios-sync-test.XXXXXX")"
trap 'rm -rf "$OUT"' EXIT
xcrun swiftc "$ROOT/ios/Shared/Base64.swift" \
  "$ROOT/ios/Shared/MlDsa.swift" \
  "$ROOT/ios/Shared/PasskeyRecord.swift" \
  "$ROOT/ios/Shared/VaultStore.swift" \
  "$ROOT/ios/Tests/main.swift" -o "$OUT/test-sync"
"$OUT/test-sync" "$ROOT/tests/sync/merge-fixtures.json"

# Native ML-DSA signer against @noble/post-quantum's known answers.
xcrun swiftc -O "$ROOT/ios/Shared/MlDsa.swift" "$ROOT/ios/Tests/MlDsaKAT/main.swift" -o "$OUT/mldsa-kat"
"$OUT/mldsa-kat" "$ROOT/tests/fixtures/ml-dsa-kat.json"
