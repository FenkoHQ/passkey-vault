# Fenko Vault

Intercepts WebAuthn API calls and stores passkeys locally, bypassing the browser's native passkey UI. Available as a browser extension for Chromium browsers and Firefox, and as an Android passkey provider app.

## Download

| Platform | Get it | Status |
| --- | --- | --- |
| <img src="https://raw.githubusercontent.com/alrra/browser-logos/main/src/chrome/chrome_24x24.png" width="16" alt=""/> **Chrome** · <img src="https://raw.githubusercontent.com/alrra/browser-logos/main/src/edge/edge_24x24.png" width="16" alt=""/> **Edge** · <img src="https://raw.githubusercontent.com/alrra/browser-logos/main/src/brave/brave_24x24.png" width="16" alt=""/> **Brave** · <img src="https://raw.githubusercontent.com/alrra/browser-logos/main/src/opera/opera_24x24.png" width="16" alt=""/> **Opera** | [Chrome Web Store](https://chromewebstore.google.com/detail/passkey-vault/lopekoolgoijpmaidblgfgelbkfkgmod) | Available |
| <img src="https://raw.githubusercontent.com/alrra/browser-logos/main/src/firefox/firefox_24x24.png" width="16" alt=""/> **Firefox** | [Firefox Add-ons](https://addons.mozilla.org/en-US/firefox/addon/fenko-vault/) | Available |
| <img src="https://cdn.simpleicons.org/android/3DDC84" width="16" alt=""/> **Android** | [Google Play](https://play.google.com/store/apps/details?id=nz.fenko.passkeyvault) | Available |

> Found a bug? [Open an issue](https://github.com/FenkoHQ/passkey-vault/issues).

---

## Screenshots

<table>
  <tr>
    <td align="center" valign="top" width="33%">
      <img src="docs/readme/vault.png" width="240" alt="Passkeys and 2FA codes in one searchable vault"/>
    </td>
    <td align="center" valign="top" width="33%">
      <img src="docs/readme/totp.png" width="240" alt="Expandable details for every entry"/>
    </td>
    <td align="center" valign="top" width="33%">
      <img src="docs/readme/search.png" width="240" alt="Search across passkeys and 2FA codes at once"/>
    </td>
  </tr>
  <tr>
    <td align="center"><sub><b>One searchable vault</b></sub></td>
    <td align="center"><sub><b>Details on every entry</b></sub></td>
    <td align="center"><sub><b>Find anything fast</b></sub></td>
  </tr>
  <tr>
    <td align="center" valign="top">
      <img src="docs/readme/add-code.png" width="240" alt="Add a 2FA code by otpauth URI, pasted QR, or uploaded image"/>
    </td>
    <td align="center" valign="top">
      <img src="docs/readme/lock.png" width="240" alt="Lock the vault behind a PIN"/>
    </td>
    <td></td>
  </tr>
  <tr>
    <td align="center"><sub><b>Add codes by URI or QR image</b></sub></td>
    <td align="center"><sub><b>Lock behind a PIN</b></sub></td>
    <td></td>
  </tr>
</table>

---

## Features

- **WebAuthn interception** — captures `navigator.credentials.create()` and `navigator.credentials.get()` before the browser handles them
- **Local storage** — passkeys stay in browser local storage, no external server
- **TOTP / 2FA codes** — built-in RFC 6238 / 4226 authenticator with live codes, clipboard copy, and `otpauth://` import (paste a URI, paste a QR screenshot, or upload a QR image — decoded locally, no camera)
- **Unified vault** — passkeys and 2FA codes share one searchable list with per-type filters; each entry expands to show its details
- **Vault lock** — an optional PIN or passphrase encrypts the vault at rest and locks the popup; set, change, or remove it any time
- **Backup & import** — export all passkeys (including private keys) and TOTP entries as a password-encrypted JSON file, import on another device or the mobile app
- **Move in from anywhere** — import passkeys and MFA seeds from CXF, Bitwarden, Proton Pass, Dashlane, 1Password, KeePassXC, LastPass, Keeper, Google Authenticator, Aegis, 2FAS, andOTP, FreeOTP+, Raivo and Ente Auth; export back out as CXF, `otpauth://` or CSV — Options → Import & Export ([details](docs/porting/README.md))
- **Cross-device sync** — optional Nostr-based sync chain using a BIP-39 seed phrase; passkeys and 2FA codes sync end-to-end encrypted
- **Emergency access** — standalone recovery page for vault management without the extension popup
- **Chrome, Firefox & Android** — one codebase; browser extension plus a native Android passkey provider

---

## Import and export: what has been tested

Most import formats were written from the vendor's published format and are checked by automated tests against sample files. Only a few have been confirmed by someone importing a real export. Proton Pass passkeys were one of the unconfirmed ones, and they did not import until a user reported it.

**Import**

| Source                                                 | Passkeys     | MFA codes    |
| ------------------------------------------------------ | ------------ | ------------ |
| Fenko Vault backup                                     | Confirmed    | Confirmed    |
| Proton Pass (JSON)                                     | Confirmed    | Samples only |
| Bitwarden (JSON)                                       | Samples only | Samples only |
| Dashlane (JSON)                                        | Samples only | Samples only |
| Credential Exchange Format (Apple, Google and others)  | Samples only | Samples only |
| 1Password (1PUX, CSV)                                  | Not read     | Samples only |
| Bitwarden, Dashlane, KeePassXC, LastPass, Keeper (CSV) | Not read     | Samples only |
| Google Authenticator (QR, text)                        | n/a          | Samples only |
| Aegis, 2FAS, Ente Auth                                 | n/a          | Samples only |
| andOTP, FreeOTP+, Raivo, LastPass Authenticator        | n/a          | Samples only |

**Export**

| Format                           | Read back by                        | Status       |
| -------------------------------- | ----------------------------------- | ------------ |
| Fenko Vault backup               | Another Fenko Vault                 | Confirmed    |
| Credential Exchange Format (CXF) | Apple, Google, 1Password, Bitwarden | Samples only |
| `otpauth://` list                | Aegis, Ente Auth, 2FAS              | Samples only |
| CSV                              | Spreadsheets, Fenko Vault           | Samples only |

- **Confirmed**: a real export was imported, or a real app read the file.
- **Samples only**: automated tests pass on sample files; nobody has reported a real file yet.
- **Not read**: Fenko Vault takes only MFA codes from that file. Most of these files hold no passkeys.

### Help confirm a format

If you use one of these apps, try it and [open an issue](https://github.com/FenkoHQ/passkey-vault/issues/new) with the result, whether it worked or not. Say which app and version wrote the file, which browser you imported in, and the exact message if it failed. "Bitwarden JSON, passkeys and MFA, Firefox, worked" is a useful report, and it moves a row to Confirmed.

Do not attach a real export: it holds your private keys. If a sample would help, make a throwaway account, register a passkey on a test site such as [webauthn.io](https://webauthn.io), and export that.

---

## Installation

Already using Fenko Vault? Read the [upgrade guide](docs/UPGRADING.md) before updating your devices.

### Chrome, Edge, Brave, Opera

[Install from the Chrome Web Store](https://chromewebstore.google.com/detail/passkey-vault/lopekoolgoijpmaidblgfgelbkfkgmod). The same listing covers all Chromium-based browsers.

### Firefox

[Install from Firefox Add-ons](https://addons.mozilla.org/en-US/firefox/addon/fenko-vault/).

### Android

[Install from Google Play](https://play.google.com/store/apps/details?id=nz.fenko.passkeyvault), then enable Fenko Vault under **Settings → Passwords & accounts → Passkeys** as a credential provider.

Prefer sideloading? A signed APK ships with each [GitHub release](https://github.com/FenkoHQ/passkey-vault/releases). Note the APK and the Play build are signed with different keys, so a device can't upgrade between them — pick one.

### Build from source

Requires Node.js 18+.

```bash
git clone https://github.com/FenkoHQ/passkey-vault.git
cd passkey-vault
npm install

npm run build          # Chrome
npm run build:firefox  # Firefox
npm run build:all      # Both
```

**Load in Chrome:**

1. Open `chrome://extensions/`
2. Enable Developer mode
3. Click "Load unpacked" → select `dist/`

A development build shows its commit as its version, such as `0.12.0+2d873fb`, on `chrome://extensions` and in the options page.

Every development build has the extension ID `opnaemnnjkoolijgdldhjfinpjmhkagi`, whichever folder it is loaded from, so the vault carries over to a newer build. To update, load the new folder the same way, or replace the files in the loaded folder and click the reload icon. **Remove** deletes the vault.

**Load in Firefox:**

1. Open `about:debugging#/runtime/this-firefox`
2. Click "Load Temporary Add-on..."
3. Select `dist-firefox/manifest.json`

---

## How it works

1. A content script injects into every page and overrides the native WebAuthn API
2. On `credentials.create()`, the background script generates an ES256 (ECDSA P-256) key pair, or an ML-DSA-44 or ML-DSA-65 key pair when the site lists one of those before ES256, creates a valid attestation response, and stores the passkey. ML-DSA issuance can be turned off under Advanced settings. The Android and iOS providers sign with ES256 and ML-DSA passkeys and create ES256 ones
3. On `credentials.get()`, it signs the challenge with the stored private key using proper CBOR encoding
4. The popup reads directly from `chrome.storage.local` — no background message passing for display
5. TOTP codes are derived locally from each entry's secret using HMAC-SHA1/256/512; the popup caches the current code and refreshes it once per second while the vault is open
6. With a PIN or passphrase set, the vault moves into AES-256-GCM encrypted storage under a key derived with scrypt (N=2^17, r=8, p=1), and the popup gates behind a lock screen; removing it moves the vault back to cleartext. Vaults locked by older versions are re-keyed to scrypt on their next unlock

---

## How sync works

Cross-device sync is optional and off by default. When you enable it, your devices exchange end-to-end encrypted messages over public [Nostr](https://github.com/nostr-protocol/nips) relays — there is no Fenko account, no server that holds your vault, and nothing a relay operator can read.

**Setup.** Enabling sync generates a BIP-39 seed phrase (the "sync chain"). You type that phrase into your other devices; every device holding the phrase is on the chain. The phrase never leaves your devices.

**Key derivation.** From the seed, each device derives two things with PBKDF2 (100k iterations, SHA-256): an AES-256-GCM key for encrypting sync payloads, and a secp256k1 keypair for signing Nostr events. Different chains derive different keys.

**Transport.** Sync messages are standard Nostr events (NIP-01): kind `30078` (application data) with a `d` tag of `pksync-<chainId>`, signed with BIP340 Schnorr signatures. The event content is AES-GCM ciphertext. A relay — or anyone watching one — sees ciphertext, the chain tag, and event timing. Passkey IDs, relying-party domains, device names, and counts of what you store are all inside the encrypted payload.

**What gets synced.** Passkeys (including private keys — that's the point of sync) and TOTP entries. Merging is additive: a device adds entries it doesn't have and updates ones with a newer creation time. Sync never deletes local data.

**Receiving.** Devices verify each event's Schnorr signature and ID hash before decrypting, ignore replayed event IDs, and discard anything that doesn't decrypt with the chain key.

**Relays.** Events are published to all configured relays and subscriptions run on all of them, so two devices sync if they share at least one working relay. The defaults:

| Relay | Operator |
| --- | --- |
| `wss://vaultsync.fenko.nz` | Fenko (us) — runs [nosflare](https://github.com/Spl0itable/nosflare), accepts only kind 30078 sync events |
| `wss://relay.damus.io` | Damus |
| `wss://nos.lol` | nos.lol |
| `wss://relay.nostr.band` | nostr.band |

You can add or remove relays in the extension options. On restricted networks, whitelisting `vaultsync.fenko.nz` (WebSocket, port 443) is enough for sync to work.

**Sync v5.** Devices now sync with protocol v5. It uses the same recovery phrase, so updating needs no action. What changes:

- Each device has its own keys, generated on the device and never derived from the phrase. Every message carries a post-quantum signature (ML-DSA-65) inside the encryption, and each device publishes under its own Nostr key.
- Relays no longer see a chain ID. Events are tagged with a value derived from the phrase that changes every 30 days.
- Folders, folder membership and each passkey's key type sync with the entries. Edits are ordered by a hybrid logical clock: an edit made after seeing another device's edit wins even when its clock runs slow, and a device whose clock runs far ahead cannot win.
- Each device reports a digest of its vault, so sync settings show which devices are in sync.
- Each device repeats its sync records on every relay it connects to, so two devices that share only one working relay still find each other.
- A device sends nothing until every relay it can reach has delivered what it holds, so it learns that device approval is on before it shares the vault.

**Device approval (optional).** Off by default: anyone with the recovery phrase can add a device, as before. When you turn it on, every device already on the chain stays approved and a new device must be approved from one of them. Evicting a device gives the others a new key it does not get; that key is shared with hybrid X25519 + ML-KEM-768. With approval on, the phrase alone no longer recovers synced data: if you lose every approved device, only a backup brings your vault back. Approval cannot be turned off for that chain.

**Older versions (v4 bridge).** A chain that existed before v5 keeps sending and reading the old protocol (v4) beside v5, so devices you have not updated keep syncing. The bridge turns itself off once every device this one has heard from has updated, or 90 days after this device first ran v5, whichever comes first. You can turn it off sooner in sync settings, and turning on device approval ends it. The bridge never carries folders, folder membership, or passkeys of a key type older versions cannot use, and what it brings in from an older device never removes them. A chain created on this version uses v5 only. A device that joins a chain after updating sends nothing in the v4 format until it has heard from the chain's other devices, and starts the bridge only if one of them still runs it or none runs v5 yet. When the bridge ends, the device replaces the copy of the vault it left on relays in the v4 format, which anyone with the phrase could read. A device that has not been updated keeps publishing its own v4 copy until it is.

**Relay allowlists.** With v5 every device signs with its own key. Sync settings list each device's relay key, and, while the bridge runs, the chain key older versions use. To run your own relay, see the [self-hosted relay guide](docs/relay/README.md).

**More than one chain.** A device can be on several chains, each with its own recovery phrase, devices and keys, for example one for personal accounts and one shared with a team. The chain you set up first is the default chain. Each top-level folder (a collection) can be bound to any of the chains this device is on, and its subfolders and entries follow it. Entries outside any folder, and collections you have never bound, stay on the default chain. Each chain sends only what it carries, so a device on one chain never receives collections bound only to another. A collection bound to two chains is bridged: this device copies its entries between them, and sync settings say so. Taking an entry or a collection off a chain removes it from that chain's other devices, unless another chain they are on still carries it. Deleting an entry removes it on every chain. A device that already received a passkey keeps a working copy until the passkey is re-registered at its site, whether you take it off the chain or evict the device. The v4 bridge runs on the default chain only.

---

## Project structure

```
src/
├── background/         # Service worker / background script
├── content/            # Content script + WebAuthn injection
├── crypto/             # BIP-39, ECDSA, AES-GCM, secure storage
├── porting/            # Import/export for other providers' formats (CXF, CSV, vendor JSON)
├── sync/               # Nostr-based sync service
├── ui/                 # popup, options, import, sync-setup, sync-settings, emergency
├── manifest.json       # Chrome MV3
└── manifest.firefox.json
```

---

## Security

- Passkeys and TOTP secrets live in `chrome.storage.local`. Without a PIN or passphrase they are in cleartext. With one they are encrypted, but anyone with a copy of the browser profile can try every 6-digit PIN within hours on a GPU, however slow the key derivation; a short PIN mainly protects against someone at the unlocked computer. Use a passphrase of four or more random words, or a PIN of 10+ digits, and treat the profile as sensitive regardless
- Export files contain private keys and TOTP secrets — treat them like passwords. The CXF, otpauth:// and CSV exports are plaintext because the receiving app expects that; delete them once imported. The popup's password-protected backup is the one to keep
- Sync payloads are end-to-end encrypted; relays never see plaintext (see [How sync works](#how-sync-works))
- Anyone who obtains your sync seed phrase can join your chain and receive your vault — protect it like the vault itself
- This is a research/developer tool, not a production credential manager

---

## License

MIT
