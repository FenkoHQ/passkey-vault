/**
 * Folders in the extension vault: storage through the PIN lifecycle, record
 * deletion, backup import and export, and the sync adapter. Runs the real
 * background service and secure storage against an in-memory
 * chrome.storage.local; only the relay-facing sync service is stubbed.
 */

jest.mock('../src/sync/sync-service', () => ({
  syncService: {
    initialize: jest.fn(async () => {}),
    disconnect: jest.fn(async () => {}),
    requestSync: jest.fn(async () => {}),
    broadcastPasskeyUpdate: jest.fn(async () => {}),
    getStatus: jest.fn(() => ({ connected: false })),
    getDebugLogs: jest.fn(() => []),
    clearDebugLogs: jest.fn(),
  },
}));

import type { FolderState } from '../src/sync/folders';
import type { SyncVaultAdapter } from '../src/sync/sync-service';

type StorageData = Record<string, unknown>;
type Reply = { success: boolean; [field: string]: unknown };
type Respond = (type: string, payload?: Record<string, unknown>) => Promise<Reply>;
type SyncServiceModule = { syncService: Record<string, jest.Mock> };

const PIN = '1234';
const FOLDERS_KEY = 'vault_folders';
const ENCRYPTED_FOLDERS_KEY = 'passext_encrypted_folders';

const passkey = {
  id: 'pk-1',
  credentialId: 'cred-1',
  type: 'public-key',
  rpId: 'example.com',
  origin: 'https://example.com',
  user: { id: 'u', name: 'user', displayName: 'User' },
  privateKey: 'private-key',
  publicKey: 'public-key',
  createdAt: 1,
  counter: 0,
  backupEligible: true,
  backupState: true,
  backupSource: 'created',
};

const totp = {
  id: 'totp-1',
  type: 'totp',
  issuer: 'GitHub',
  account: 'ali',
  secretB64: 'SGk=',
  algorithm: 'SHA1',
  digits: 6,
  period: 30,
  counter: 0,
  createdAt: 1,
};

const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value));

function useFakeStorage(): StorageData {
  const data: StorageData = {};
  const keysOf = (keys: unknown): string[] =>
    keys == null ? Object.keys(data) : Array.isArray(keys) ? keys : [keys as string];
  const local = chrome.storage.local as unknown as Record<string, jest.Mock>;
  local.get.mockReset().mockImplementation(async (keys: unknown) => {
    const result: StorageData = {};
    for (const key of keysOf(keys)) {
      if (data[key] !== undefined) result[key] = clone(data[key]);
    }
    return result;
  });
  local.set.mockReset().mockImplementation(async (items: StorageData) => {
    for (const [key, value] of Object.entries(items)) data[key] = clone(value);
  });
  local.remove.mockReset().mockImplementation(async (keys: unknown) => {
    for (const key of keysOf(keys)) delete data[key];
  });
  local.clear.mockReset().mockImplementation(async () => {
    for (const key of Object.keys(data)) delete data[key];
  });
  return data;
}

async function loadBackground(): Promise<{
  send: Respond;
  sync: SyncServiceModule['syncService'];
}> {
  const runtime = chrome.runtime as unknown as Record<string, unknown>;
  const listeners: Array<(m: unknown, s: unknown, r: (v: unknown) => void) => void> = [];
  runtime.onMessage = { addListener: (fn: (typeof listeners)[number]) => listeners.push(fn) };
  for (const event of ['onInstalled', 'onStartup', 'onSuspend']) {
    runtime[event] = { addListener: jest.fn() };
  }

  let sync!: SyncServiceModule['syncService'];
  await jest.isolateModulesAsync(async () => {
    await import('../src/background/background');
    sync = ((await import('../src/sync/sync-service')) as unknown as SyncServiceModule).syncService;
  });

  const popup = { id: chrome.runtime.id, url: chrome.runtime.getURL('popup.html') };
  const send: Respond = (type, payload) =>
    new Promise((resolve) => listeners[0]({ type, payload }, popup, (v) => resolve(v as Reply)));
  return { send, sync };
}

/** Create a top-level folder and file both records in it. */
async function fileBoth(send: Respond): Promise<string> {
  const created = await send('EDIT_FOLDERS', { action: 'create', name: 'Work' });
  const id = (created.folders as FolderState['folders'])[0].id;
  await send('EDIT_FOLDERS', {
    action: 'file',
    recordKind: 'passkey',
    recordId: 'pk-1',
    folderId: id,
  });
  await send('EDIT_FOLDERS', {
    action: 'file',
    recordKind: 'totp',
    recordId: 'totp-1',
    folderId: id,
  });
  return id;
}

function filedIn(reply: Reply, kind: string, recordId: string): string | null | undefined {
  const entries = (reply.memberships || []) as FolderState['memberships'];
  return entries.find((entry) => entry.recordKind === kind && entry.recordId === recordId)
    ?.folderId;
}

let storage: StorageData;

beforeEach(() => {
  storage = useFakeStorage();
  storage.passkeys = [passkey];
  storage.totp_entries = [totp];
});

describe('folder storage', () => {
  it('keeps folders in cleartext storage while there is no PIN', async () => {
    const { send } = await loadBackground();
    const id = await fileBoth(send);

    const listed = await send('LIST_FOLDERS');

    expect(listed.success).toBe(true);
    expect((listed.folders as FolderState['folders']).map((folder) => folder.name)).toEqual([
      'Work',
    ]);
    expect(filedIn(listed, 'passkey', 'pk-1')).toBe(id);
    expect(storage[FOLDERS_KEY]).toEqual({
      folders: listed.folders,
      memberships: listed.memberships,
    });
  });

  it('moves folders into the encrypted store with the PIN, and keeps them across a PIN change', async () => {
    const { send } = await loadBackground();
    const id = await fileBoth(send);

    expect((await send('SETUP_MASTER_PASSWORD', { password: PIN })).success).toBe(true);
    expect(storage[FOLDERS_KEY]).toBeUndefined();
    expect(storage[ENCRYPTED_FOLDERS_KEY]).toBeDefined();
    expect(JSON.stringify(storage[ENCRYPTED_FOLDERS_KEY])).not.toContain('Work');

    await send('CHANGE_MASTER_PASSWORD', { currentPassword: PIN, newPassword: '5678' });
    await send('LOCK_SECURE_STORAGE');
    expect((await send('LIST_FOLDERS')).success).toBe(false);
    await send('UNLOCK_SECURE_STORAGE', { password: '5678' });

    expect(filedIn(await send('LIST_FOLDERS'), 'totp', 'totp-1')).toBe(id);
  });

  it('gives folders back to cleartext storage when the PIN is removed', async () => {
    const { send } = await loadBackground();
    const id = await fileBoth(send);
    await send('SETUP_MASTER_PASSWORD', { password: PIN });

    expect((await send('REMOVE_MASTER_PASSWORD', { currentPassword: PIN })).success).toBe(true);

    expect(storage[ENCRYPTED_FOLDERS_KEY]).toBeUndefined();
    expect(filedIn(await send('LIST_FOLDERS'), 'passkey', 'pk-1')).toBe(id);
  });
});

describe('folder edits', () => {
  it('refuses to file a record the vault does not hold', async () => {
    const { send } = await loadBackground();
    await send('EDIT_FOLDERS', { action: 'create', name: 'Work' });

    const reply = await send('EDIT_FOLDERS', {
      action: 'file',
      recordKind: 'passkey',
      recordId: 'nope',
      folderId: null,
    });

    expect(reply.success).toBe(false);
  });

  it('reports a refused edit with its code', async () => {
    const { send } = await loadBackground();
    let parentId: string | null = null;
    for (let level = 0; level < 4; level++) {
      const reply = await send('EDIT_FOLDERS', { action: 'create', name: `L${level}`, parentId });
      parentId = (reply.folders as FolderState['folders']).find((f) => f.name === `L${level}`).id;
    }

    const reply = await send('EDIT_FOLDERS', { action: 'create', name: 'Too deep', parentId });

    expect(reply).toMatchObject({ success: false, code: 'depth' });
  });

  it('unfiles a deleted passkey and a deleted TOTP entry', async () => {
    const { send } = await loadBackground();
    await fileBoth(send);

    await send('DELETE_PASSKEY', { credentialId: 'cred-1' });
    await send('DELETE_TOTP_ENTRY', { id: 'totp-1' });

    const listed = await send('LIST_FOLDERS');
    expect(filedIn(listed, 'passkey', 'pk-1')).toBeNull();
    expect(filedIn(listed, 'totp', 'totp-1')).toBeNull();
  });
});

describe('backups', () => {
  it('exports folders with the vault', async () => {
    const { send } = await loadBackground();
    const id = await fileBoth(send);

    const exported = await send('EXPORT_VAULT');

    expect(filedIn(exported.folders as Reply, 'totp', 'totp-1')).toBe(id);
  });

  it('restores a backup’s folders with its records', async () => {
    const { send } = await loadBackground();
    const id = await fileBoth(send);
    const backup = (await send('EXPORT_VAULT')).folders as FolderState;
    await send('DELETE_PASSKEY', { credentialId: 'cred-1' });
    await send('EDIT_FOLDERS', { action: 'delete', id });

    const imported = await send('IMPORT_VAULT', { passkeys: [passkey], folders: backup });

    expect(imported).toMatchObject({ success: true, passkeys: 1 });
    const listed = await send('LIST_FOLDERS');
    expect(filedIn(listed, 'passkey', 'pk-1')).toBe(id);
    expect(
      (listed.folders as FolderState['folders']).find((folder) => folder.id === id).deleted
    ).toBeUndefined();
  });

  it('leaves a v1 backup’s records at the root', async () => {
    const { send } = await loadBackground();
    await send('DELETE_PASSKEY', { credentialId: 'cred-1' });

    await send('IMPORT_VAULT', { passkeys: [passkey] });

    const listed = await send('LIST_FOLDERS');
    expect(listed.memberships).toEqual([]);
    expect(storage[FOLDERS_KEY]).toBeUndefined();
  });
});

describe('the sync adapter', () => {
  it('offers folders apart from the v4 snapshot', async () => {
    storage.sync_config = {
      enabled: true,
      chainId: 'a'.repeat(32),
      deviceId: 'device-a',
      deviceName: 'Laptop',
      seedHash: 'a'.repeat(64),
    };
    const { send, sync } = await loadBackground();
    const id = await fileBoth(send);
    await new Promise((resolve) => setTimeout(resolve, 0));
    const adapter = sync.initialize.mock.calls[0][4] as SyncVaultAdapter;

    const snapshot = await adapter.getSnapshot();
    expect(Object.keys(snapshot).sort()).toEqual(['deletions', 'passkeys', 'totpEntries']);

    // v5 carries the folders with what the default chain carries.
    const contents = await adapter.contents!();
    expect(contents.folders.folders.map((folder) => folder.id)).toEqual([id]);

    await adapter.mergeContents!(
      {
        passkeys: [],
        totpEntries: [],
        deletions: [],
        folders: {
          folders: [{ id: 'peer', name: 'Peer', parentId: null, createdAt: 1, updatedAt: 1 }],
          memberships: [],
        },
      },
      'peer-device',
      { newer: () => null, deletes: () => null }
    );
    const names = ((await send('LIST_FOLDERS')).folders as FolderState['folders']).map(
      (folder) => folder.name
    );
    expect(names.sort()).toEqual(['Peer', 'Work']);
  });
});
