/**
 * Issue #23: a mistyped recovery phrase joins a different, empty chain. The
 * overview says when a chain this device did not create has no other device.
 */

import { webcrypto } from 'crypto';
import {
  BridgeEnd,
  ChainOrigin,
  createSyncState,
  decideBridge,
  describeSync,
  endBridge,
  type SyncStateV5,
} from '../../src/sync/sync-state';
import { createDeviceSecrets, loadDevice } from '../../src/sync/sync-v5';

const SEED_HASH = 'ab'.repeat(32);
const CHAIN_ID = SEED_HASH.slice(0, 32);
const V4_PEER = '3f0c8a52-6f0e-4d0c-9f43-0a3f0f4f6c11';

beforeAll(() => {
  if (!globalThis.crypto?.subtle) {
    Object.defineProperty(globalThis, 'crypto', { value: webcrypto });
  }
});

/** The state with one more v5 device enrolled. */
function withPeer(state: SyncStateV5): SyncStateV5 {
  const { card: peer } = loadDevice(createDeviceSecrets(), 'Laptop');
  const devices = { ...state.roster.devices, [peer.id]: peer };
  return { ...state, roster: { ...state.roster, devices } };
}

describe('describeSync alone', () => {
  it('is set once a joined chain has settled with no other device', async () => {
    const joined = await createSyncState(SEED_HASH, CHAIN_ID, ChainOrigin.Joined);
    const settled = decideBridge(joined, []);

    expect(describeSync(settled, [], null).alone).toBe(true);
  });

  it('waits until the relays have been read', async () => {
    const joined = await createSyncState(SEED_HASH, CHAIN_ID, ChainOrigin.Joined);

    expect(describeSync(joined, [], null).alone).toBe(false);
  });

  it('is clear when a v5 device is on the chain', async () => {
    const joined = await createSyncState(SEED_HASH, CHAIN_ID, ChainOrigin.Joined);
    const settled = withPeer(decideBridge(joined, []));

    expect(describeSync(settled, [], null).alone).toBe(false);
  });

  it('is clear when a device on an older version is known', async () => {
    const joined = await createSyncState(SEED_HASH, CHAIN_ID, ChainOrigin.Joined);
    const settled = decideBridge(joined, []);

    expect(describeSync(settled, [V4_PEER], null).alone).toBe(false);
  });

  it('stays set after the bridge of an empty joined chain ends', async () => {
    const joined = await createSyncState(SEED_HASH, CHAIN_ID, ChainOrigin.Joined);
    const ended = endBridge(decideBridge(joined, []), BridgeEnd.User);

    expect(describeSync(ended, [], null).alone).toBe(true);
  });

  it('is clear on a chain this device created', async () => {
    const created = await createSyncState(SEED_HASH, CHAIN_ID, ChainOrigin.Created);

    expect(describeSync(created, [], null).alone).toBe(false);
  });
});
