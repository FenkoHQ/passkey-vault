# Upgrade Fenko Vault

## Before you update

1. Open the vault and export an encrypted backup. In the browser extension, use **Backup** in the popup. On Android, open **Tools → Export backup** and set a password.
2. Keep the backup file, its password, and your sync recovery phrase somewhere safe. The recovery phrase alone is not a backup of every device's local vault.
3. Plan to update every device on the same sync chain. Devices running versions before 0.10.0 cannot sync with newer versions until they are updated.

Update the installed extension or Android app in place. Removing the extension deletes its local vault. Android installs from Google Play and the downloadable APK use different signing keys, so one cannot update the other in place.

## Backup files

Backups exported after this update use a new file format.

- This version imports every older backup: plain and password-protected files from the browser extension and from the Android app. The backup you export before updating stays usable.
- Older versions cannot import the new files. The browser extension reports that it does not recognise the file, and an older Android app may report that it imported 0 entries. Update the device first, then import.
- A backup made by a version newer than the one installed is refused, and nothing from it is imported. Update the app, then import the file again.
- If a backup holds a passkey of a type this version cannot use, that passkey is skipped and named in the import result. Everything else in the backup imports.
- Backups include your folders. Restoring a backup made before folders existed puts its entries outside any folder.

## After you update

1. If your browser vault has a PIN, open the extension and unlock it. Sign-in and 2FA codes are unavailable while it is locked. Sync also pauses while it is locked and resumes after you unlock.
2. If the extension asks for a backup after upgrading from 0.9.4 or earlier, use **Backup** in the popup to export an encrypted file before changing vault entries or your PIN. This is a one-time step for PIN-protected vaults. Sign-in works once the vault is unlocked, even before the backup is exported.
3. Check **Settings → Sync** in the extension for its connection and last sync time. On Android, check the **Sync** tab. If needed, use **Sync Now** after updating and unlocking the browser vault.

Android asks for your fingerprint, face, PIN, or pattern when you use a passkey. This is normal. The browser extension also requires an unlocked vault, but some sites require a separate verification step that the extension does not provide.

## Sync after the update

- Your recovery phrase and sync chain stay the same. There is nothing to enter again.
- Devices sync with protocol v5 from now on. Devices you have not updated keep syncing through the v4 bridge for up to 90 days. The bridge ends sooner once every device has updated. Update every device within that time: after the bridge ends, a device on an older version stops syncing until it is updated.
- A device you add to the chain after updating turns the bridge on only if another device on the chain still needs it.
- When the bridge ends, each updated device removes the copy of your vault it left on relays in the old format. A device still on an older version keeps publishing its own copy until it is updated, so update every device before you turn on device approval.
- **Settings → Sync** (the **Devices** tab) in the extension, and the **Sync** tab on Android, show whether the bridge is on, which devices are in sync, and each device's relay key. If you run your own relay that only accepts listed keys, add every key shown there.
- Device approval is optional and off. Read its warning before turning it on: once on, the recovery phrase alone no longer adds a device or recovers synced data, and it cannot be turned off for that chain.
- Installing an older version after this one is not supported. A version leaves sync settings saved by a newer version untouched and syncs only with the old protocol, which works only while other devices still run the bridge.

## More than one sync chain

- Your existing chain becomes the default chain. Nothing changes until you add another one.
- Add a chain in **Settings → Sync**, on the **Chains** tab in the extension, or in the **Sync chains** panel on Android. Create a new chain and save its recovery phrase, or join one with a phrase from another device. Each chain has its own phrase.
- A new chain carries nothing until you bind a collection (a top-level folder) to it. Entries outside any folder stay on the default chain.
- Taking a collection off a chain removes its entries from that chain's other devices, unless another chain they are on still carries them. A device that already received a passkey keeps a working copy until you re-register that passkey at its site. The same applies to a device you evict.
- To leave the default chain, leave the other chains first.
- Devices on older versions see only the default chain.

If sync still does not resume, check that every device is updated, the browser vault is unlocked, and the devices share a working relay. Keep the backup and local vault intact while you [report the problem](https://github.com/FenkoHQ/passkey-vault/issues).

## Post-quantum passkeys

- The browser extension creates an ML-DSA passkey for a site that asks for ML-DSA before ES256. Other sites get ES256 passkeys as before, and existing passkeys do not change. To create only ES256 passkeys, turn off **Post-quantum passkeys (ML-DSA)** under **Settings → Advanced**.
- ML-DSA passkeys sync to updated devices only. The v4 bridge does not carry them.
- The Android and iOS apps sign in with ML-DSA passkeys once both the extension and the app are updated. Passkeys the apps create are still ES256.
- The Fenko Vault backup keeps ML-DSA passkeys. CXF and passkey CSV exports leave them out and say how many.
