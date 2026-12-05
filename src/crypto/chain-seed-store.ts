/**
 * Seeds of extra sync chains, by chain id. Kept like the main sync seed:
 * encrypted while a PIN'd vault is unlocked, raw `chrome.storage.local` when
 * no PIN is set, refused while a PIN'd vault is locked.
 */

import { secureStorage } from './secure-storage';

/** Raw storage key, used only when no PIN is set. */
export const CHAIN_SEEDS_KEY = 'sync_chain_seeds';

const LOCKED_MESSAGE = 'Secure storage is locked. Please unlock with master password.';

function readSeeds(value: unknown): Record<string, string> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return {};
  }
  return Object.fromEntries(
    Object.entries(value).filter((entry): entry is [string, string] => typeof entry[1] === 'string')
  );
}

export async function loadChainSeeds(): Promise<Record<string, string>> {
  if (secureStorage.isStorageUnlocked()) {
    return readSeeds(await secureStorage.getChainSeeds());
  }
  if (await secureStorage.isSetup()) {
    throw new Error(LOCKED_MESSAGE);
  }
  return readSeeds((await chrome.storage.local.get(CHAIN_SEEDS_KEY))[CHAIN_SEEDS_KEY]);
}

export async function saveChainSeeds(seeds: Record<string, string>): Promise<void> {
  if (secureStorage.isStorageUnlocked()) {
    await secureStorage.storeChainSeeds(seeds);
    return;
  }
  if (await secureStorage.isSetup()) {
    throw new Error(LOCKED_MESSAGE);
  }
  await chrome.storage.local.set({ [CHAIN_SEEDS_KEY]: seeds });
}
