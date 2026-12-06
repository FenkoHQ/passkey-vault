/**
 * Extra sync chains in the extension: creating, binding a collection,
 * what each chain's adapter carries, leaving, and the seed through the PIN
 * lifecycle. Runs the real background service against an in-memory
 * chrome.storage.local; only the relay-facing sync services are stubbed.
 */

jest.mock('../src/sync/sync-service', () => {
  const stub = () => ({
    initialize: jest.fn(async function (this: { chainId: string }, chainId: string) {
      this.chainId = chainId;
    }),
    disconnect: jest.fn(async () => {}),
    requestSync: jest.fn(async () => {}),
    broadcastPasskeyUpdate: jest.fn(async () => {}),
    getStatus: jest.fn(function (this: { chainId?: string }) {
      return { connected: false, chainId: this.chainId ?? null, lastError: '' };
    }),
    syncOverview: jest.fn(() => null),
    getDebugLogs: jest.fn(() => []),
    clearDebugLogs: jest.fn(),
  });
  const extras: Array<ReturnType<typeof stub>> = [];
  return {
    syncService: stub(),
    extras,
    SyncService: jest.fn(() => {
      const service = stub();
      extras.push(service);
      return service;
    }),
  };
});

import type { FolderState } from '../src/sync/folders';
import type { SyncVaultAdapter } from '../src/sync/sync-service';

type StorageData = Record<string, unknown>;
type Reply = { success: boolean; [field: string]: unknown };
type Respond = (type: string, payload?: Record<string, unknown>) => Promise<Reply>;
type Stub = Record<string, jest.Mock>;
type SyncModule = { syncService: Stub; extras: Stub[] };

const DEFAULT_CHAIN = 'a'.repeat(32);
const PIN = '1234';

const passkey = (id: string) => ({
  id,
  credentialId: `cred-${id}`,
  type: 'public-key',
  rpId: 'example.com',
  origin: 'https://example.com',
  user: { id: 'u', name: 'user', displayName: 'User' },
  privateKey: 'private-key',
  publicKey: 'public-key',
  createdAt: 1,
  counter: 0,
});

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

async function loadBackground(): Promise<{ send: Respond; sync: SyncModule }> {
  const runtime = chrome.runtime as unknown as Record<string, unknown>;
  const listeners: Array<(m: unknown, s: unknown, r: (v: unknown) => void) => void> = [];
  runtime.onMessage = { addListener: (fn: (typeof listeners)[number]) => listeners.push(fn) };
  for (const event of ['onInstalled', 'onStartup', 'onSuspend']) {
    runtime[event] = { addListener: jest.fn() };
  }

  let sync!: SyncModule;
  await jest.isolateModulesAsync(async () => {
    await import('../src/background/background');
    sync = (await import('../src/sync/sync-service')) as unknown as SyncModule;
  });

  const popup = { id: chrome.runtime.id, url: chrome.runtime.getURL('popup.html') };
  const send: Respond = (type, payload) =>
    new Promise((resolve) => listeners[0]({ type, payload }, popup, (v) => resolve(v as Reply)));
  return { send, sync };
}

let storage: StorageData;

beforeEach(() => {
  storage = useFakeStorage();
  storage.passkeys = [passkey('home-1'), passkey('team-1')];
  storage.sync_config = {
    enabled: true,
    chainId: DEFAULT_CHAIN,
    deviceId: 'device-a',
    deviceName: 'Laptop',
    seedHash: 'a'.repeat(64),
  };
});

/** A collection holding team-1, bound to `chainId` as well as the default. */
async function teamCollection(send: Respond, chainId: string): Promise<string> {
  const created = await send('EDIT_FOLDERS', { action: 'create', name: 'Team' });
  const id = (created.folders as FolderState['folders'])[0].id;
  await send('EDIT_FOLDERS', {
    action: 'file',
    recordKind: 'passkey',
    recordId: 'team-1',
    folderId: id,
  });
  expect((await send('BIND_COLLECTION', { folderId: id, chainId, bound: true })).success).toBe(
    true
  );
  return id;
}

describe('extra sync chains', () => {
  it('needs the default chain first', async () => {
    delete storage.sync_config;
    const { send } = await loadBackground();
    const reply = await send('CREATE_EXTRA_CHAIN', { label: 'Team' });
    expect(reply.success).toBe(false);
  });

  it('creates a chain with its own state, seed and service, without the v4 bridge', async () => {
    const { send, sync } = await loadBackground();
    const reply = await send('CREATE_EXTRA_CHAIN', { label: 'Team', deviceName: 'Laptop' });
    expect(reply.success).toBe(true);
    expect(String(reply.mnemonic).split(' ')).toHaveLength(24);

    const chainId = reply.chainId as string;
    expect(storage.sync_chains).toEqual([
      expect.objectContaining({ chainId, label: 'Team', deviceName: 'Laptop' }),
    ]);
    expect((storage.sync_chain_seeds as Record<string, string>)[chainId]).toMatch(/^[0-9a-f]{64}$/);
    expect((storage[`sync_v5:${chainId}`] as { bridge: { on: boolean } }).bridge.on).toBe(false);
    // The default chain's state key is untouched.
    expect(storage.sync_v5).toBeUndefined();
    expect(sync.extras).toHaveLength(1);
    expect(sync.extras[0].initialize.mock.calls[0][0]).toBe(chainId);

    // Joining the same chain again is refused.
    const again = await send('JOIN_EXTRA_CHAIN', { mnemonic: reply.mnemonic });
    expect(again.success).toBe(false);
  });

  it('carries only bound collections on the extra chain, and everything on the default', async () => {
    const { send, sync } = await loadBackground();
    const { chainId } = await send('CREATE_EXTRA_CHAIN', { label: 'Team' });
    const team = await teamCollection(send, chainId as string);

    const extra = sync.extras[0].initialize.mock.calls[0][4] as SyncVaultAdapter;
    const carried = await extra.contents!();
    expect(carried.passkeys.map((record) => record.id)).toEqual(['team-1']);
    expect(carried.folders.folders.map((folder) => folder.id)).toEqual([team]);

    const chains = await send('GET_SYNC_CHAINS');
    expect(chains.collections).toEqual([
      { id: team, name: 'Team', chains: [DEFAULT_CHAIN, chainId] },
    ]);
    expect(
      (chains.chains as Array<{ isDefault: boolean }>).map((chain) => chain.isDefault)
    ).toEqual([true, false]);

    const main = sync.syncService.initialize.mock.calls[0][4] as SyncVaultAdapter;
    const ids = (records: Array<{ id: string }>) => records.map((record) => record.id).sort();
    expect(ids((await main.contents!()).passkeys)).toEqual(['home-1', 'team-1']);

    // Off the default chain: neither v5 nor the v4 bridge there carries it any more.
    await send('BIND_COLLECTION', { folderId: team, chainId: DEFAULT_CHAIN, bound: false });
    expect(ids((await main.contents!()).passkeys)).toEqual(['home-1']);
    expect(ids((await main.getSnapshot()).passkeys)).toEqual(['home-1']);
    expect(ids((await extra.contents!()).passkeys)).toEqual(['team-1']);
  });

  it('keeps a record unshared from the extra chain when the default still carries it', async () => {
    const { send, sync } = await loadBackground();
    const { chainId } = await send('CREATE_EXTRA_CHAIN', { label: 'Team' });
    const team = await teamCollection(send, chainId as string);
    const extra = sync.extras[0].initialize.mock.calls[0][4] as SyncVaultAdapter;
    const carried = await extra.contents!();

    // A peer on the extra chain unshares team-1.
    await extra.mergeContents!(
      {
        passkeys: [],
        totpEntries: [],
        deletions: [],
        folders: { folders: [], memberships: [] },
        share: { bindings: {}, marks: { 'passkey:team-1': { off: true, at: Date.now() + 1000 } } },
      },
      'peer',
      { newer: () => null, deletes: () => null }
    );
    expect((storage.passkeys as Array<{ id: string }>).map((record) => record.id).sort()).toEqual([
      'home-1',
      'team-1',
    ]);
    expect(carried.passkeys).toHaveLength(1);
    expect((await extra.contents!()).passkeys).toHaveLength(0);

    // Off the default too: the next unshare from the extra chain alone would drop it.
    await send('BIND_COLLECTION', { folderId: team, chainId: DEFAULT_CHAIN, bound: false });
    const collections = (await send('GET_SYNC_CHAINS')).collections as Array<{ chains: string[] }>;
    expect(collections[0].chains).toEqual([chainId]);
  });

  it('refuses to leave the default chain before the extra ones, then leaves cleanly', async () => {
    const { send, sync } = await loadBackground();
    const { chainId } = await send('CREATE_EXTRA_CHAIN', { label: 'Team' });

    expect((await send('LEAVE_SYNC_CHAIN')).success).toBe(false);
    expect((await send('LEAVE_EXTRA_CHAIN', { chainId })).success).toBe(true);
    expect(sync.extras[0].disconnect).toHaveBeenCalled();
    expect(storage.sync_chains).toEqual([]);
    expect(storage.sync_chain_seeds).toEqual({});
    expect(storage[`sync_v5:${chainId}`]).toBeUndefined();
    expect((await send('LEAVE_SYNC_CHAIN')).success).toBe(true);
  });

  it('moves extra chain seeds into the encrypted store with the PIN, and back without it', async () => {
    const { send } = await loadBackground();
    const { chainId } = await send('CREATE_EXTRA_CHAIN', { label: 'Team' });
    const seed = (storage.sync_chain_seeds as Record<string, string>)[chainId as string];

    expect((await send('SETUP_MASTER_PASSWORD', { password: PIN })).success).toBe(true);
    expect(storage.sync_chain_seeds).toBeUndefined();
    expect(JSON.stringify(storage.passext_encrypted_chain_seeds)).not.toContain(seed);

    await send('CHANGE_MASTER_PASSWORD', { currentPassword: PIN, newPassword: '5678' });
    expect((await send('REMOVE_MASTER_PASSWORD', { currentPassword: '5678' })).success).toBe(true);
    expect(storage.sync_chain_seeds).toEqual({ [chainId as string]: seed });
    expect(storage.passext_encrypted_chain_seeds).toBeUndefined();
  });
});
