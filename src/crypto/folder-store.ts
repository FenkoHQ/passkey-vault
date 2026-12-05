/**
 * Folder storage for the extension. Mirrors the TOTP store: encrypted when the
 * vault is unlocked, raw `chrome.storage.local` when no PIN is set, refused
 * while a PIN'd vault is locked.
 */

import { secureStorage, StorageActivity } from './secure-storage';
import { FOLDERS_STORAGE_KEY, readFolderState, type FolderState } from '../sync/folders';

const LOCKED_MESSAGE = 'Secure storage is locked. Please unlock with master password.';

export async function loadFolders(activity = StorageActivity.Record): Promise<FolderState> {
  if (secureStorage.isStorageUnlocked()) {
    return readFolderState(await secureStorage.getFolders(activity));
  }
  if (await secureStorage.isSetup()) {
    throw new Error(LOCKED_MESSAGE);
  }
  const result = await chrome.storage.local.get(FOLDERS_STORAGE_KEY);
  return readFolderState(result[FOLDERS_STORAGE_KEY]);
}

export async function saveFolders(
  state: FolderState,
  activity = StorageActivity.Record
): Promise<void> {
  if (secureStorage.isStorageUnlocked()) {
    await secureStorage.storeFolders(state as unknown as Record<string, unknown>, activity);
    return;
  }
  if (await secureStorage.isSetup()) {
    throw new Error(LOCKED_MESSAGE);
  }
  await chrome.storage.local.set({ [FOLDERS_STORAGE_KEY]: state });
}
