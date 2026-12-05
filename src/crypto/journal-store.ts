/**
 * Sync journal storage for the extension. Kept like folders and TOTP entries:
 * encrypted while a PIN'd vault is unlocked, raw `chrome.storage.local` when
 * no PIN is set, refused while a PIN'd vault is locked.
 */

import { secureStorage } from './secure-storage';
import { SYNC_JOURNAL_KEY } from '../sync/sync-monitor';

const LOCKED_MESSAGE = 'Secure storage is locked. Please unlock with master password.';

export async function loadSyncJournal(): Promise<unknown> {
  if (secureStorage.isStorageUnlocked()) {
    return secureStorage.getSyncJournal();
  }
  if (await secureStorage.isSetup()) {
    throw new Error(LOCKED_MESSAGE);
  }
  return (await chrome.storage.local.get(SYNC_JOURNAL_KEY))[SYNC_JOURNAL_KEY] ?? null;
}

export async function saveSyncJournal(record: object): Promise<void> {
  if (secureStorage.isStorageUnlocked()) {
    await secureStorage.storeSyncJournal(record as Record<string, unknown>);
    return;
  }
  if (await secureStorage.isSetup()) {
    throw new Error(LOCKED_MESSAGE);
  }
  await chrome.storage.local.set({ [SYNC_JOURNAL_KEY]: record });
}

/** Drop the journal in every form it may be stored in. */
export async function deleteSyncJournal(): Promise<void> {
  await chrome.storage.local.remove(SYNC_JOURNAL_KEY);
  await secureStorage.deleteSyncJournal();
}
