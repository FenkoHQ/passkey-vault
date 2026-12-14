# Changelog

All notable changes to Passkey Vault are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/).

## [Unreleased]

## [0.14.2] - 2026-12-15

### Fixed

- The popup shows the unlock screen whenever the vault is locked. It could
  open the vault view with "Failed to load passkeys" instead, which looked as
  if the PIN had been skipped. No passkeys or codes were shown.
- The popup no longer draws the unlock, setup and vault screens stacked on top
  of each other while it starts.

## [0.14.1] - 2026-12-07

### Fixed

- Importing Proton Pass passkeys works in Firefox. In 0.14.0 it failed there
  with "The operation failed for an operation-specific reason".

## [0.14.0] - 2026-12-07

### Changed

The vault can now be locked with a passphrase, and its key is slower to guess.

Anyone with a copy of your browser profile (a computer backup, a stolen disk,
malware) could try every 6-digit PIN against the vault in about 11 seconds on
one gaming graphics card. A slower key now multiplies the cost of each guess;
only a longer secret multiplies the number of guesses.

- **Passphrases.** The vault takes a passphrase of 8 or more characters, or a
  PIN of 4 or more digits, in the popup and in Options. Existing PINs keep
  working. A short PIN mainly stops someone at your unlocked computer: even
  with the slower key, every 6-digit PIN can be tried within hours from a copy
  of the profile. Use four or more random words, or a PIN of 10 or more
  digits.
- **A slower key.** The vault key now comes from scrypt (128 MiB, the
  parameters OWASP recommends) instead of 100,000 rounds of PBKDF2, which makes
  each guess on a graphics card roughly a hundred times or more as expensive.
  Unlocking takes about a third of a second longer on a fast laptop, and up to
  a second or two on a slow one.
- **Existing vaults upgrade themselves** on the next unlock; after this update
  the vault asks for its PIN once. Everything is re-encrypted in one step, so
  an interrupted upgrade leaves the vault as it was and is tried again next
  time. An older version of the extension cannot open an upgraded vault.
- **Encrypted backups** use the same key derivation and record it in the
  file, so later versions can raise the cost. Older backups still import, and
  a backup from a newer version says so instead of "wrong password". New
  backups need a password of at least 12 characters. Earlier versions cannot
  import a backup made by this one, so update every device before moving a
  backup between them.
- **Android and iOS** read and write the same backup format, with the same
  12-character minimum.

### Security

- The vault no longer keeps a log of every passkey you create or sign in with
  in the extension's ordinary storage. That log named the site, the passkey
  and the account, was written whether or not debug logging was on, and with a
  PIN set sat outside the vault's encryption. It is now kept only while
  console logging is on, only in memory, without the account name, and is
  cleared when the vault locks. The log earlier versions saved is deleted when
  you update.
- A web page could make the vault fetch a Related Origin Requests file from any
  host name it chose, including addresses on your own network. The vault now
  only fetches from public Internet names, only for sites you let it handle,
  never while it is locked, and only a few times per site.
- Passkey site names are checked against the full Public Suffix List, as
  Chrome does, so a page on a shared host such as github.io can no longer
  create passkeys that would be offered on every other site there.
- "Remove device" in sync settings now works. It takes the device off the list
  for good, and says plainly that this does not cut it off: the device still
  has your recovery phrase. To cut it off, start a new sync chain and join only
  the devices you keep, which the page now offers to do. Device names and relay
  addresses on the sync Debug tab are shown as plain text.

### Fixed

- When a site such as Teleport refuses an imported passkey because its synced
  setting differs from the one it registered, the vault now helps fix it. If
  you sign in again with the same passkey within three minutes, the passkey
  picker offers to retry with the other setting and saves it if you accept.
  For a passkey whose synced setting is a guess, the sign-in notice now says
  "Passkey Sent" rather than "Signed In". When a site refuses a new passkey
  because the vault already holds one for that account, the message now tells
  you to remove the old passkey from the site first.
- Importing a Proton Pass export brings in its passkeys. They failed with
  "Unrecognised private key encoding" while the 2FA codes imported.
- Joining a sync chain refuses a recovery phrase whose first or last word is
  wrong. Before, any 12 or 24 words from the list were accepted, and the
  device joined a different, empty chain.
- Sync settings warn when no other device is on a chain this device joined,
  which is what a mistyped recovery phrase leads to. The warning names the
  fix: leave sync and join again with the right words.

## [0.13.1] - 2026-12-06

### Added

- Folders for passkeys and 2FA codes, nested up to four levels deep. Create,
  rename, move and delete folders in the extension settings or under Tools in
  the mobile app, file an entry from its details, and narrow the vault list to
  one folder. Deleting a folder moves what it holds to the folder above it.
  Folders sync between devices on sync v5.
- Backups include folders. A backup from an earlier version restores its
  entries outside any folder.
- Importing a backup into a vault that already holds its entries restores
  the backup's folders and filing.
- Sync v5. Each device has its own keys, messages carry a post-quantum
  signature, relays no longer see a chain ID, and folders, folder membership
  and passkey key types sync. The recovery phrase stays the same.
- Optional device approval in sync settings. New devices must be approved
  from an approved one, and an evicted device stops receiving the vault.
  Once on, the recovery phrase alone no longer recovers synced data.
- Sync settings show which devices are in sync, the state of the v4 bridge,
  and each device's relay key for relay allowlists.
- A device that joins a chain created on this version syncs with v5 only. One
  that joins an older chain turns the v4 bridge on only if another device
  still needs it.
- When the v4 bridge ends, a device replaces the copy of the vault it left
  on relays in the v4 format.
- Sync sends nothing until every reachable relay has delivered what it
  holds, and repeats each device's sync records on every relay it connects
  to.
- An edit made after receiving another device's edit wins even when this
  device's clock runs slow.
- Sync health in sync settings (a Health tab in the extension, a panel in
  the mobile app): each relay's connection state, accepted writes,
  round-trip time, last accepted write and last refusal, and for each
  device when it was last seen, its sync version and whether it matches
  this vault. Nothing from it leaves the device.
- A sync journal on each device records devices joining and being evicted,
  key changes, vault snapshots sent and merged with their counts, resolved
  conflicts, relay refusals, and devices falling out of and back into sync.
  It keeps the latest 500 entries, is stored like the vault, holds no site
  names, accounts or keys, and can be exported from sync settings.
- Sync settings warn when a new device joins the chain, when a device has
  been online for over 30 minutes without matching this vault, and when no
  relay has been reachable or accepted a write for over 5 minutes.
- More than one sync chain per device. Create or join extra chains in sync
  settings (a Chains tab in the extension, a panel in the mobile app), each
  with its own recovery phrase, devices and status. Your existing chain
  becomes the default chain and keeps syncing as before.
- Choose which chains carry each top-level folder (a collection). Its
  subfolders and entries follow it. Entries outside any folder stay on the
  default chain. A collection on two chains is marked as bridged, because
  this device copies its entries between them.
- Taking an entry or collection off a chain removes it from that chain's
  other devices, unless another chain they are on still carries it. Deleting
  an entry still removes it everywhere.
- A chain can only edit, take off or delete entries it carries on this device.
  An entry moved between collections on different chains moves on a device
  that is on both, whichever chain it hears from first.
- A guide to running your own sync relay (strfry behind Caddy), with a
  Docker Compose setup and a plugin that accepts only sync events from keys
  you list.
- Post-quantum passkeys. When a site lists ML-DSA-44 or ML-DSA-65 ahead of
  ES256, the extension creates an ML-DSA passkey; otherwise it creates ES256
  as before. Existing passkeys are unchanged. Turn it off under Advanced
  settings to create only ES256 passkeys.
- ML-DSA passkeys sync on sync v5 and are kept in backups. They do not travel
  over the v4 bridge, and CXF and passkey CSV exports leave them out with a
  warning, because those formats cannot carry the key type.
- The Android app signs in with ML-DSA passkeys made by the extension. It
  still creates ES256 passkeys only.

### Fixed

- The vault no longer asks for the PIN again about 30 seconds after unlocking.
  Chrome stops an idle extension service worker, and the unlock key lived only
  in its memory, so the auto-lock timeout never took effect. The key is now
  kept in session storage, which stays in memory, is cleared when the browser
  quits and cannot be read by content scripts. The vault locks once the
  timeout passes with no activity, using a browser alarm (new `alarms`
  permission) when the worker is asleep. Firefox before 115 keeps the old
  behaviour.
- The "Never" auto-lock option locked the vault immediately instead of
  keeping it unlocked.
- WebAuthn requests now follow the browser's validation, timeout, and error
  behavior more closely. PRF results and client data reach sites in the
  expected form.
- Passkey confirmation and account selection now run in extension-owned
  dialogs. A web page cannot read the account list or approve a request by
  scripting the dialog.
- New sync recovery phrases no longer fail when the word list runs short.

### Changed

- Chains created before this version keep syncing with devices that have not
  updated, through a v4 bridge. It ends once every device has updated or
  after 90 days, and can be turned off sooner in sync settings. Chains
  created on this version use v5 only.
- A passkey's key type is kept when a device on an older version sends back
  a copy without it.
- Backups use a new file format. This version still imports every older
  backup, plain or password-protected, from the browser extension and the
  mobile app. Older versions cannot import the new files, so update every
  device before moving a backup between them.
- A backup made by a newer version of Fenko Vault is refused with a message,
  and nothing from it is imported.
- Password-protected backups record how their key was derived, so a later
  version can strengthen the encryption and still open older files.
- Each new passkey records its key type. Passkeys created before this release
  keep working unchanged. Import skips a passkey of a type this version cannot
  use and lists it, instead of importing it as the wrong type.
- New sync chains default to a 24-word recovery phrase. 12 words remain
  available. Existing chains and recovery phrases are unchanged.
- The Android app can now choose the recovery phrase length when
  creating a sync chain.

## [0.12.1] - 2026-10-29

### Fixed

- Bitwarden passkeys imported from JSON now use the credential IDs sites expect
  in the browser, on Android, and on iOS. Earlier imports are repaired when the
  vault starts, unlocks, or syncs.
- Imported passkeys now keep their own synced state across devices. If a site
  still rejects a passkey imported before this release, import the original
  file again to update that state. Existing vault-created passkeys keep their
  previous sign-in behavior.
- Multiple accounts on one site can each register a passkey.
- WebAuthn requests containing a view of a larger buffer now use only the
  requested bytes.

### Changed

- Passkey details now offer a "Synced passkey" switch for sites that need a
  different setting. New passkeys are backup eligible, and report as backed up
  once sync is configured.
- Import now reports when it updates or repairs a passkey.

## [0.12.0] - 2026-09-21

### Knowing a passkey by its site

Passkey entries now carry the site's own icon instead of a row of identical
keyholes. The icon comes from one of two places, both of them already on the
machine: the icon the site serves during a passkey ceremony, read from the page
that is already open, and on Chrome and Edge the browser's own favicon cache.

No favicon is ever fetched from a third party, and opening the vault makes no
request at all. Icons live in a local cache keyed by registrable domain, stay
out of the sync bundle and out of exports, and are wiped with the vault.

### Added

- Site icons on passkey entries, captured during a create or sign-in ceremony
  and re-encoded to a 32x32 PNG before being stored.
- Icons for existing entries on Chrome and Edge, read from the browser's local
  favicon cache via the new `favicon` permission. This is a lookup in the
  profile's own database; it makes no network request.
- `npm run test:e2e`, which loads the built extension into Chromium and drives
  the popup: rendering, icons, the copy flow, and console errors.

### Changed

- Copying a passkey's details moved from the row into the expanded detail
  panel, and now asks first. The confirmation says what reaches the clipboard:
  the site, the username and the public key, but not the private key.
- The icon tooltip names the site rather than repeating the entry type.
- Spacing across the popup: one gutter for every band, so rows line up with the
  search field and the footer, separators run the full width, and rows are
  shorter. Three more entries fit without scrolling.
- The footer keeps sync and backup; the feedback link moved out.
- Extension pages declare `img-src 'self' data:`, so a page in the extension
  cannot load a remote image even by mistake.

### Security

- Site icons are never shown in the consent dialogs that run inside a calling
  page. A logo there would let one site wear another's mark while the user
  approves a credential.
- An icon captured from a page is decoded and redrawn before it is stored, so
  only pixels are kept. SVG is refused outright.

## [0.11.0] - 2026-09-10

### Moving in from another provider

Passkeys and MFA seeds can now come from the apps you are leaving, instead of
being retyped by hand. Import reads the Credential Exchange Format the FIDO
Alliance defined for exactly this, the vendor JSON of the major password
managers, the backups of the authenticator apps, and a CSV template for
anything else. Export writes the same formats back out.

Everything is parsed on the device. Nothing is uploaded, and encrypted exports
are refused with the setting to change rather than a request for another
provider's password.

### Added

- Import passkeys and MFA seeds from other providers: Credential Exchange
  Format (Apple, Google, 1Password, Bitwarden, Dashlane), Bitwarden, Proton
  Pass and Dashlane JSON, Google Authenticator export payloads, Aegis, 2FAS,
  andOTP, FreeOTP+, Raivo, Ente Auth, LastPass Authenticator, and the TOTP
  column of Bitwarden, 1Password, Apple Passwords, Proton Pass, Dashlane,
  KeePassXC, LastPass and Keeper exports.
- Fillable CSV templates for MFA seeds and passkeys, downloadable from the
  import page and importable as-is.
- Export in Credential Exchange Format, as an `otpauth://` URI list, or as CSV,
  alongside the existing Fenko backup.
- Paste a Google Authenticator export QR (`otpauth-migration://`) or several
  `otpauth://` URIs at once into Add Code.

### Changed

- Options has an Import & Export section: the import page, both CSV templates,
  and the export format picker now live there instead of in the Danger Zone,
  which keeps only Clear All Passkeys and Factory Reset.

## [0.10.0] - 2026-09-07

### Sync upgrade

Update every device in a sync chain together. Protocol v4 keeps older clients
on separate relay addresses so they cannot resurrect deleted credentials.
Existing local credentials, passwords, and recovery phrases are preserved.
Old relay history is not imported; updated devices republish their local vaults.
Update devices holding your credentials before relying on a fresh installation.

### Fixed

- Use matching sync keys and deterministic conflict resolution across browser,
  Android, and iOS, including deletion records and signature counter floors.
- Merge native snapshots without overwriting newer credentials or losing restores.
- Split large encrypted snapshots into bounded relay events and stop retrying
  unacknowledged events after five attempts.
- Keep passkey lookups responsive during sync connections and password derivation.
- Replace the native reset sentinel with a dedicated bridge operation and migrate
  obsolete sync configuration fields.
- Build and test iOS with Xcode 26, including an unsigned device archive.

### Platform status

Chrome, Firefox, and Android are release targets. iOS remains in development:
TestFlight signing is not configured, and vault locking, file export, wipe,
and provider setup still need work. No standalone desktop app is included.
Mobile sync delivery errors are not yet shown in the UI.

### Added

- **Advanced settings for the WebAuthn ceremony.** Everything the vault used to
  assert as a constant is now a setting: user verification, the backup flags
  (BE/BS), the signature counter, the AAGUID, and the reported attachment. The
  card shows the exact flag byte each combination produces, for registration and
  for sign-in.

  Defaults reproduce 0.9.6 byte for byte, so a vault that never opens the page
  signs exactly as before. What the settings are for:
  - **User verification** — the vault has no verification step, so reporting UV
    is a claim it cannot back up. Leaving it on is what makes Google and other
    passwordless sign-ins work; turning it off is honest and makes those sites
    ask for a password. Real verification is still [#5](https://github.com/FenkoHQ/passkey-vault/issues/5).
  - **Backup flags** — a synced credential is what BE/BS were added to describe,
    but sites read them in different ways, so they are off until you say so.
  - **Signature counter** — every device keeps its own counter, which looks like
    a cloned authenticator to a site that checks. Sending zero is what platform
    passkey providers do.
  - **AAGUID** — keep the Fenko Vault identity so sites show the vault by name
    and icon, or go all-zero and stay anonymous.

## [0.9.6] - 2026-08-06

### Fixed

- **Sign-in broke on every site that requires user verification.** 0.9.5 cleared
  the UV bit in authenticator data, so Google and anyone else asking for
  `userVerification` treated the assertion as a 2-Step-Verification-only
  security key and fell back to asking for a password. The bit is set again and
  existing credentials work as before.

  It is still a claim the extension cannot back up — a click in the consent card
  is user presence, not verification — and it stays that way until there is a
  real ceremony to derive it from. That work needs a mandatory vault PIN and is
  tracked in [#5](https://github.com/FenkoHQ/passkey-vault/issues/5) for 1.x.
  Android is unaffected: it gates signing on the device lock screen and reports
  what actually happened.

## [0.9.5] - 2026-08-05

A security release covering the findings from a full-codebase review. The vault
now actually encrypts what it said it encrypted, the lock actually locks, and
the Android provider stops vouching for callers it never checked.

**Cross-site passkeys still work.** 0.9.3 broke Meta/Facebook sign-in by
rejecting any cross-site `rpId`, and 0.9.4 fixed it with Related Origin
Requests. Nothing here narrows that path: the new secure-origin check runs
before the same-site test and only rejects plain `http:` pages, the
`/.well-known/webauthn` lookup is untouched, and `https://*/*` host permissions
are retained so the background can still fetch it. The Related Origin Requests
test suite passes unchanged.

### Security

- **Android: any installed app could mint assertions for any site.** The
  provider derived the signing origin as `https://<rpId>` whenever
  `CallingAppInfo.getOrigin()` was null, which is every non-browser caller. It
  now derives `android:apk-key-hash:<sha256(signing cert)>` from the caller's
  own certificate, so a relying party's asset links decide whether that app is
  allowed. A caller-supplied `clientDataHash` is honoured only for callers the
  platform has confirmed as privileged.
- **Silent assertions from a compromised page.** The consent dialogs live in the
  page's DOM, so any script on the site could hide them and synthesise a click,
  producing signed assertions with no user present. Every dialog handler now
  ignores untrusted events.
- **A web page could write to the vault.** `PASSKEY_STORE_REQUEST` was relayed
  from the page without any origin validation, letting any site plant entries
  under another site's `rpId` or overwrite a real credential's private key. The
  relay and the background handler are both gone.
- **The PIN did not encrypt anything.** Private keys and TOTP seeds were written
  to cleartext storage on every save, alongside the encrypted copy. The
  encrypted store is now the only copy once a PIN is set, and existing vaults
  are migrated on first unlock (see below).
- **The lock did not lock.** A locked vault still signed assertions and emitted
  TOTP codes by falling back to the cleartext copy. Credential and TOTP
  operations are now refused until the vault is unlocked, and the popup reads
  through the background worker instead of raw storage.
- **Both providers claimed the user was verified when nobody was.** The UV flag
  was hardcoded on every ceremony. The extension no longer sets it, and Android
  sets it only when the device lock screen actually verified the user.
- **`http:` pages could run ceremonies.** WebAuthn is secure-context only, but
  the content script accepted direct page messages on plain HTTP, exposing PRF
  output that never reaches the relying party and so cannot be caught by any
  server-side origin check. Insecure origins are now rejected, and the Chrome
  manifest matches `https` plus localhost rather than `<all_urls>`.
- **Stored XSS in the mobile vault.** An imported backup could put markup in a
  passkey's `counter` and reach the native bridge, which hands out every private
  key and TOTP seed. The value is coerced to a number, imported records are
  normalised, and both WebViews now ship a Content-Security-Policy.
- **Release workflow leaked its Chrome Web Store token.** The access token
  derived from the refresh token was interpolated into `run:` blocks, and the
  runner prints those verbatim; only registered secrets get masked. It is now
  registered with `::add-mask::`.

### Added

- **A feedback link, in the extension popup and settings sidebar and in the
  mobile app's header and Tools tab.** It opens a short form in your browser.
  Nothing is collected automatically and the form asks for no account. If a
  website ever refuses one of your passkeys, that is the single most useful
  thing you can tell us.

### Breaking

- **Sites that require user verification will refuse the extension.** The
  extension used to claim the user had been verified on every ceremony, which
  was untrue: it has no verification step. It no longer sets that flag, so a
  relying party configured with `userVerification: "required"` will now reject
  the assertion instead of accepting a false one. Sites that ask for user
  verification as preferred, which is most of them, are unaffected. Restoring
  compatibility means adding a real per-assertion prompt, not restating the
  claim.
- **A locked vault no longer signs anything.** With a PIN set, sign-in, TOTP
  codes and vault listings all fail until you unlock in the popup, including
  after the 30-minute auto-lock. Previously the lock only hid the UI while the
  vault kept serving credentials from the cleartext copy.
- **PIN'd vaults must export a backup once, after upgrading.** Changes to the
  vault (adding or deleting a passkey or 2FA code, importing, resetting,
  changing the PIN) are refused until you export an encrypted backup from the
  popup, which the popup prompts for. **Signing in keeps working throughout.**
  This exists because the upgrade is one-way: the first unlock deletes the
  cleartext copies, and 0.9.4 treats those as authoritative, so unlocking on the
  older build would overwrite the encrypted store with an empty one and destroy
  the vault. The backup is your route back to 0.9.4, via its import page. Vaults
  with no PIN are unaffected, since nothing is deleted for them.
- **Chrome no longer runs on plain `http://` pages**, other than `localhost` and
  `127.0.0.1`. WebAuthn is secure-context only and browsers never offered it
  there. `host_permissions` narrows from `*://*/*` to `https://*/*`. Firefox was
  already scoped this way.
- **Android prompts for the device lock screen on every passkey use.** There is
  no way to opt out, since the alternative is signing while claiming a
  verification that never happened.
- **Sync starts only once the vault is unlocked**, for vaults with a PIN. The
  chain seed now lives in the encrypted store, so after a browser restart sync
  stays down until you unlock. It resumes automatically on unlock.
- **Removing your PIN writes the vault back out unencrypted**, which is the
  pre-PIN layout and what makes the vault readable again without a PIN.
- Android credentials created by another app now record that app's signing
  identity as their origin instead of a fabricated `https://<rpId>`. Existing
  records keep the value they were stored with.
- The internal `STORE_PASSKEY` message and its `PASSKEY_STORE_REQUEST` page
  relay are gone. No shipped code sent either.

### Changed

- **Existing vaults migrate on first unlock.** Vaults with a PIN set before this
  release keep a cleartext copy that the encrypted store may never have seen.
  The first unlock merges those records in, keeping whichever is newer, then
  deletes the cleartext keys. Nothing is lost, and the cleanup runs once.
- **Android asks for your lock screen before signing**, using whichever method
  the device has: fingerprint, face, PIN or pattern. Devices with no lock screen
  at all still work, and report the user as unverified rather than pretending.
- **Removing your PIN restores the unencrypted layout**, so the vault stays
  readable exactly as it was before the PIN was set.

## [0.9.4] - 2026-07-15

A hotfix for cross-origin passkeys that broke in 0.9.3.

### Fixed

- **Facebook (and other cross-site) passkeys work again.** The 0.9.3 hardening
  pass rejected any request where the `rpId` was not same-site with the page,
  which broke RPs that deliberately use a cross-site RP ID — most visibly Meta,
  whose Facebook passkeys use the `accounts.meta.com` RP ID on
  `accountscenter.facebook.com`. The vault now implements WebAuthn Related
  Origin Requests: when the RP ID is not same-site, it consults the RP's
  `/.well-known/webauthn` file and honours the origins the RP itself authorizes
  (subject to the spec's five-label cap). The same-origin anti-forgery
  protection from 0.9.3 is unchanged — the allowlist is served from the RP ID's
  own HTTPS origin, which only the RP controls.

## [0.9.3] - 2026-07-13

A security hardening pass and an easier way to get the vault onto your other
devices.

### Security

- **Cross-origin passkey forgery fixed.** The content script now binds the
  request origin to `window.location.origin` and checks the `rpId` against the
  registrable suffix, closing an account-takeover path.
- **No more silent passkey creation.** Creating a passkey now shows a confirm
  dialog.
- **PRF secret is no longer exposed.** It was being embedded in the
  server-visible `authenticatorData`; it now stays local.
- **XSS hardening.** Quote-safe `escapeHtml` and an escaped `device.id`.
- **Storage data-loss fixes.** Sync merges, popup deletes, and imports now keep
  the encrypted store consistent (reconcile-on-unlock), imports restore TOTP and
  validate before clearing, and changing the master PIN is now atomic.
- **Cross-device sync now derives a shared key.** The PBKDF2 salt is derived
  deterministically from the chain ID instead of being random per device.

### Added

- **Get the vault on your other devices.** The sync Devices tab now links to the
  Chrome, Firefox, and Android listings so you can install and join the chain
  from another device.

## [0.9.2] - 2026-06-30

A Firefox fix that makes the extension actually work there, and a clearer store
name.

### Fixed

- **Firefox now works.** The extension talked to the browser through promise-style
  `chrome.*` calls, which only return promises on Chrome. On Firefox those calls
  returned nothing, so the vault never loaded and passkey sign-in hung. Firefox now
  uses its promise-based `browser` API, so storage reads and the WebAuthn flow work.
- **Firefox manifest:** dropped a background `type: module` declaration that older
  supported Firefox versions reject, and stopped emitting the unsupported
  `version_name` key.

### Changed

- **Clearer name.** The extension is now listed as **Fenko Vault | Passkey and MFA
  Manager** in both stores.

## [0.9.1] - 2026-06-14

A fix for sync being hard to reach, plus a Firefox store requirement.

### Fixed

- **Sync is reachable again.** Settings → Sync pointed you to the popup to set
  it up, but the popup had no sync entry — a dead end. There's now a **Set up
  sync** button in Settings → Sync, and the popup's top-bar icon opens sync
  settings directly.

### Changed

- **Firefox:** the manifest now declares its data collection (none) — newly
  required by addons.mozilla.org. Fenko Vault is offline and end-to-end
  encrypted, so it reports collecting no data.

## [0.9.0] - 2026-06-08

The big one: Passkey Vault is now a 2FA authenticator too, everything lives in
one vault, and you can lock it behind a PIN.

### Added

- **TOTP / 2FA authenticator** (RFC 6238 / RFC 4226). Time-based and
  counter-based codes are generated locally, refresh once per second, and copy
  to the clipboard on click. SHA-1/256/512, 6–8 digits, custom periods.
- **Add codes three ways** — paste an `otpauth://` URI, paste a QR screenshot
  (Ctrl/⌘+V), or upload a QR image. Decoded on-device with jsQR; no camera and
  no new permissions.
- **Unified vault** — passkeys and 2FA codes share one searchable list with
  per-type filters (show/hide each), and every entry expands to show its
  details (issuer, account, algorithm, digits, period/counter, added date).
- **Master PIN** — set an optional 4–12 digit PIN that encrypts the vault at
  rest (AES-GCM) and gates the popup behind a lock screen. Set, change, or
  remove it from Settings → Security, lock on demand from the popup, or let it
  auto-lock after a timeout.
- **No-recovery warning** — a dismissable banner (popup) and a sidebar notice
  (settings) make clear that sync is end-to-end encrypted, the servers never
  see your keys, and there is no recovery if you lose every device and backup.

### Changed

- Backups now include TOTP entries alongside passkeys; the encrypted Nostr sync
  bundle carries 2FA codes too (end-to-end encrypted, count only on the wire).
- Reworked the popup chrome: grouped lock + settings buttons, counts folded
  into the search placeholder ("Search in N passkeys and M codes"), and the
  footer pinned to the bottom.
- Consistent "Del" buttons across passkey and 2FA rows.
- README screenshots are now dark-theme, native-ratio captures.

### Fixed

- HOTP codes are generated through the counter path instead of being derived as
  TOTP (the counter was previously ignored).
- Several state panels (2FA view, "no results", the lock screen PIN field) that
  could linger or render over the wrong screen now hide correctly.

## [0.8.1] - 2026 (prior release)

- Chrome Web Store listing assets and copy.

## [0.8.0] - 2026 (prior release)

- Assigned a Passkey Vault AAGUID to attested credentials.

## [0.7.0] - prior release

- Native browser/OS passkey fallback passthrough for sites without a stored
  passkey, with interception controls (disabled / all-sites / allowlist).

Older releases are listed on the
[GitHub releases page](https://github.com/FenkoHQ/passkey-vault/releases).

[0.9.0]: https://github.com/FenkoHQ/passkey-vault/releases/tag/v0.9.0
[0.8.1]: https://github.com/FenkoHQ/passkey-vault/releases/tag/v0.8.1
[0.8.0]: https://github.com/FenkoHQ/passkey-vault/releases/tag/v0.8.0
[0.7.0]: https://github.com/FenkoHQ/passkey-vault/releases/tag/v0.7.0
