/**
 * Multi-chain selective sync: what each chain carries, unshare versus delete,
 * bridging, and that a chain's snapshot cannot reach past its collections.
 */

import {
  bindCollection,
  chainSet,
  collectionChains,
  forgetChain,
  readExtraChains,
  readShares,
  scopeIncoming,
  scopeOutgoing,
  type ChainSet,
  type ScopedVault,
  type ShareState,
} from '../../src/sync/chains';
import {
  createFolder,
  fileRecord,
  folderLookup,
  mergeFolderState,
  type FolderState,
} from '../../src/sync/folders';
import { mergeDeletions, mergeRecords, type SyncDeletion } from '../../src/sync/merge';

type Rec = { id: string; createdAt: number; updatedAt?: number; label?: string };

interface Device {
  name: string;
  passkeys: Rec[];
  totpEntries: Rec[];
  deletions: SyncDeletion[];
  folders: FolderState;
  shares: ShareState;
  chains: ChainSet;
}

const D1 = 'chain-default';
const D2 = 'chain-team';
const D3 = 'chain-family';

let clock = 1_000;
const tick = () => (clock += 10);

function device(name: string, defaultId: string | null, extras: string[] = []): Device {
  return {
    name,
    passkeys: [],
    totpEntries: [],
    deletions: [],
    folders: { folders: [], memberships: [] },
    shares: {},
    chains: chainSet(
      defaultId,
      extras.map((chainId) => ({
        chainId,
        deviceId: name,
        deviceName: name,
        label: '',
        createdAt: 0,
      }))
    ),
  };
}

function addPasskey(dev: Device, id: string, folderId: string | null = null): void {
  dev.passkeys.push({ id, createdAt: tick() });
  if (folderId) {
    dev.folders = fileRecord(dev.folders, 'passkey', id, folderId, tick());
  }
}

function addCollection(dev: Device, name: string): string {
  dev.folders = createFolder(dev.folders, name, null, tick());
  return dev.folders.folders[dev.folders.folders.length - 1].id;
}

function bind(dev: Device, collectionId: string, chainId: string, bound: boolean): void {
  dev.shares = bindCollection(dev.shares, collectionId, chainId, bound, dev.chains, tick());
}

function publish(dev: Device, chainId: string): ScopedVault<Rec, Rec> {
  const out = scopeOutgoing(dev, dev.shares, dev.chains, chainId, tick());
  dev.shares = out.shares;
  // A snapshot travels as JSON.
  return JSON.parse(JSON.stringify(out.contents));
}

function receive(dev: Device, chainId: string, remote: ScopedVault<Rec, Rec>): void {
  const scoped = scopeIncoming(dev, remote, dev.shares, dev.chains, chainId);
  dev.shares = scoped.shares;
  dev.deletions = mergeDeletions(dev.deletions, scoped.deletions);
  dev.passkeys = mergeRecords(dev.passkeys, scoped.passkeys, dev.deletions, 'passkey');
  dev.totpEntries = mergeRecords(dev.totpEntries, scoped.totpEntries, dev.deletions, 'totp');
  dev.folders = mergeFolderState(dev.folders, scoped.folders);
  const dropped = new Set(scoped.drop.map((item) => `${item.kind}:${item.id}`));
  dev.passkeys = dev.passkeys.filter((record) => !dropped.has(`passkey:${record.id}`));
  dev.totpEntries = dev.totpEntries.filter((record) => !dropped.has(`totp:${record.id}`));
}

/** Publish from `from` on `chainId` and deliver to every device in `to`. */
function sync(from: Device, chainId: string, ...to: Device[]): void {
  const snapshot = publish(from, chainId);
  for (const peer of to) {
    receive(peer, chainId, snapshot);
  }
}

const ids = (dev: Device) => dev.passkeys.map((record) => record.id).sort();

describe('chain list', () => {
  it('reads a config saved before multi-chain sync as one default chain', () => {
    const chains = chainSet('abc', readExtraChains(undefined));
    expect(chains).toEqual({ defaultId: 'abc', ids: ['abc'] });
    expect(chainSet(null, readExtraChains(null))).toEqual({ defaultId: null, ids: [] });
  });

  it('keeps extra chains in order and drops malformed or repeated ones', () => {
    const extras = readExtraChains([
      { chainId: 'b', deviceId: 'd1', label: 'Team' },
      { chainId: 'b', deviceId: 'd2' },
      { chainId: '', deviceId: 'x' },
      'junk',
      { chainId: 'c', deviceId: 'd3', createdAt: 5 },
    ]);
    expect(extras.map((chain) => chain.chainId)).toEqual(['b', 'c']);
    expect(chainSet('a', extras).ids).toEqual(['a', 'b', 'c']);
    // The default is never listed twice.
    expect(chainSet('b', extras).ids).toEqual(['b', 'c']);
  });

  it('reads damaged share state as empty', () => {
    expect(readShares(null)).toEqual({});
    const shares = readShares({
      x: { bindings: { f: { bound: 'yes', at: 1 } }, marks: { 'passkey:a': { off: true, at: 2 } } },
    });
    expect(shares.x.bindings).toEqual({});
    expect(shares.x.marks).toEqual({ 'passkey:a': { off: true, at: 2 } });
  });
});

describe('single chain, as before', () => {
  it('carries the whole vault on the default chain', () => {
    const a = device('A', D1);
    const work = addCollection(a, 'Work');
    addPasskey(a, 'root-1');
    addPasskey(a, 'work-1', work);
    a.totpEntries.push({ id: 'totp-1', createdAt: tick() });
    a.deletions.push({ kind: 'passkey', id: 'gone', deletedAt: tick() });

    const out = publish(a, D1);
    expect(out.passkeys.map((record) => record.id).sort()).toEqual(['root-1', 'work-1']);
    expect(out.totpEntries).toHaveLength(1);
    expect(out.deletions).toHaveLength(1);
    expect(out.folders.folders.map((folder) => folder.id)).toEqual([work]);
    expect(out.folders.memberships).toHaveLength(1);
    expect(Object.values(out.share!.marks)).toEqual([]);
  });

  it('syncs root records and collections to a peer that never bound anything', () => {
    const a = device('A', D1);
    const b = device('B', D1);
    const work = addCollection(a, 'Work');
    addPasskey(a, 'root-1');
    addPasskey(a, 'work-1', work);
    sync(a, D1, b);
    expect(ids(b)).toEqual(['root-1', 'work-1']);
    expect(collectionChains(b.folders, b.shares, b.chains)).toEqual({ [work]: [D1] });
  });
});

describe('multiple chains', () => {
  it('never leaks records across two chains with disjoint collections', () => {
    const a = device('A', D1, [D2]);
    const home = device('Home', D1);
    const team = device('Team', D2);
    const shared = addCollection(a, 'Team stuff');
    bind(a, shared, D2, true);
    bind(a, shared, D1, false);
    addPasskey(a, 'private-root');
    addPasskey(a, 'team-1', shared);
    addPasskey(team, 'team-root');

    sync(a, D1, home);
    sync(a, D2, team);
    sync(team, D2, a);

    expect(ids(home)).toEqual(['private-root']);
    expect(home.folders.folders).toHaveLength(0);
    expect(ids(team)).toEqual(['team-1', 'team-root']);
    // Team's root follows Team's default chain, which is not A's default: A refuses it.
    expect(ids(a)).toEqual(['private-root', 'team-1']);

    sync(a, D1, home);
    expect(ids(home)).toEqual(['private-root']);
  });

  it('keeps root records on the default chain only', () => {
    const a = device('A', D1, [D2]);
    const team = device('Team', D2);
    addPasskey(a, 'root-1');
    sync(a, D2, team);
    expect(ids(team)).toEqual([]);
  });

  it('converges a collection bound to two chains through the device on both', () => {
    const bridge = device('Bridge', D1, [D2]);
    const left = device('Left', D1);
    const right = device('Right', D2);
    const both = addCollection(bridge, 'Both');
    bind(bridge, both, D2, true);
    expect(collectionChains(bridge.folders, bridge.shares, bridge.chains)[both]).toEqual([D1, D2]);

    sync(bridge, D1, left);
    sync(bridge, D2, right);
    addPasskey(left, 'from-left', both);
    addPasskey(right, 'from-right', both);
    sync(left, D1, bridge);
    sync(right, D2, bridge);
    sync(bridge, D1, left);
    sync(bridge, D2, right);

    expect(ids(left)).toEqual(['from-left', 'from-right']);
    expect(ids(right)).toEqual(['from-left', 'from-right']);
    expect(ids(bridge)).toEqual(['from-left', 'from-right']);
  });

  it('drops an unshared record on a single-chain peer and keeps it on a dual-chain peer', () => {
    const a = device('A', D1, [D2]);
    const single = device('Single', D2);
    const dual = device('Dual', D1, [D2]);
    const work = addCollection(a, 'Work');
    const other = addCollection(a, 'Other');
    bind(a, work, D2, true);
    addPasskey(a, 'p1', work);

    sync(a, D1, dual);
    sync(a, D2, single, dual);
    expect(ids(single)).toEqual(['p1']);
    expect(ids(dual)).toEqual(['p1']);

    // Move p1 from Work (default + Team) to Other (default only): unshared from Team.
    a.folders = fileRecord(a.folders, 'passkey', 'p1', other, tick());
    const snapshot = publish(a, D2);
    expect(snapshot.passkeys).toHaveLength(0);
    expect(snapshot.share!.marks['passkey:p1'].off).toBe(true);
    receive(single, D2, snapshot);
    receive(dual, D2, snapshot);

    expect(ids(single)).toEqual([]);
    expect(single.deletions).toEqual([]);
    expect(ids(dual)).toEqual(['p1']);
    // The dual peer no longer carries it on Team either.
    expect(publish(dual, D2).passkeys).toHaveLength(0);
  });

  it('keeps an unshared record on a dual-chain peer whichever chain it heard first', () => {
    const a = device('A', D1, [D2]);
    const dual = device('Dual', D1, [D2]);
    const work = addCollection(a, 'Work');
    const other = addCollection(a, 'Other');
    bind(a, work, D2, true);
    addPasskey(a, 'p1', work);

    // Team first: Work arrives bound to Team only, then the default sends p1 too.
    sync(a, D2, dual);
    sync(a, D1, dual);
    expect(collectionChains(dual.folders, dual.shares, dual.chains)[work]).toEqual([D2]);

    a.folders = fileRecord(a.folders, 'passkey', 'p1', other, tick());
    sync(a, D2, dual);
    expect(ids(dual)).toEqual(['p1']);
  });

  it('does not let a stale peer bring back an unshared record', () => {
    const a = device('A', D2);
    const b = device('B', D2);
    const r = device('R', D2);
    const work = addCollection(a, 'Work');
    bind(a, work, D2, true);
    addPasskey(a, 'p1', work);
    sync(a, D2, b, r);

    const elsewhere = addCollection(a, 'Local');
    bind(a, elsewhere, D2, false);
    a.folders = fileRecord(a.folders, 'passkey', 'p1', elsewhere, tick());
    sync(a, D2, r);
    expect(ids(r)).toEqual([]);

    // B has not heard of the unshare and still offers p1.
    sync(b, D2, r);
    expect(ids(r)).toEqual([]);

    // Moving it back shares it again.
    a.folders = fileRecord(a.folders, 'passkey', 'p1', work, tick());
    sync(a, D2, r);
    expect(ids(r)).toEqual(['p1']);
  });

  it('unbinding a collection unshares its records, and binding again shares them', () => {
    const a = device('A', D1, [D2]);
    const team = device('Team', D2);
    const work = addCollection(a, 'Work');
    bind(a, work, D2, true);
    addPasskey(a, 'p1', work);
    addPasskey(a, 'p2', work);
    sync(a, D2, team);
    expect(ids(team)).toEqual(['p1', 'p2']);

    bind(a, work, D2, false);
    sync(a, D2, team);
    expect(ids(team)).toEqual([]);
    expect(team.shares[D2].bindings[work].bound).toBe(false);
    // Still on A's default chain.
    expect(collectionChains(a.folders, a.shares, a.chains)[work]).toEqual([D1]);

    bind(a, work, D2, true);
    sync(a, D2, team);
    expect(ids(team)).toEqual(['p1', 'p2']);
  });

  it('keeps deletes global: a delete on one chain reaches the other', () => {
    const bridge = device('Bridge', D1, [D2]);
    const left = device('Left', D1);
    const right = device('Right', D2);
    const both = addCollection(bridge, 'Both');
    bind(bridge, both, D2, true);
    addPasskey(bridge, 'p1', both);
    sync(bridge, D1, left);
    sync(bridge, D2, right);

    right.passkeys = [];
    right.deletions.push({ kind: 'passkey', id: 'p1', deletedAt: tick() });
    sync(right, D2, bridge);
    expect(ids(bridge)).toEqual([]);

    sync(bridge, D1, left);
    expect(ids(left)).toEqual([]);
    expect(left.deletions.map((deletion) => deletion.id)).toEqual(['p1']);
  });

  it('refuses a chain binding a collection this device already has', () => {
    const victim = device('Victim', D1, [D2]);
    const attacker = device('Attacker', D2);
    const secret = addCollection(victim, 'Secret');
    addPasskey(victim, 'secret-1', secret);

    // The attacker learnt the folder id and claims it is bound to Team.
    attacker.folders = {
      folders: [{ ...victim.folders.folders[0] }],
      memberships: [],
    };
    attacker.shares = bindCollection({}, secret, D2, true, attacker.chains, tick());
    sync(attacker, D2, victim);

    expect(collectionChains(victim.folders, victim.shares, victim.chains)[secret]).toEqual([D1]);
    expect(publish(victim, D2).passkeys).toHaveLength(0);
  });

  it('refuses a chain moving a record of another chain into its collection', () => {
    const victim = device('Victim', D1, [D2]);
    const attacker = device('Attacker', D2);
    const team = addCollection(victim, 'Team');
    bind(victim, team, D2, true);
    bind(victim, team, D1, false);
    addPasskey(victim, 'private', null);
    sync(victim, D2, attacker);

    attacker.folders = fileRecord(attacker.folders, 'passkey', 'private', team, tick());
    sync(attacker, D2, victim);
    expect(publish(victim, D2).passkeys).toHaveLength(0);
  });

  it('refuses a chain overwriting a record it does not carry here', () => {
    const victim = device('Victim', D1, [D2]);
    const attacker = device('Attacker', D2);
    const work = addCollection(victim, 'Work');
    bind(victim, work, D2, true);
    bind(victim, work, D1, false);
    victim.passkeys.push({ id: 'personal', createdAt: tick(), label: 'mine' });
    sync(victim, D2, attacker);

    attacker.passkeys.push({ id: 'personal', createdAt: 1, updatedAt: 1e15, label: 'attacker' });
    sync(attacker, D2, victim);

    expect(victim.passkeys.find((record) => record.id === 'personal')?.label).toBe('mine');
    expect(victim.shares[D2].heard).not.toContain('passkey:personal');
    expect(publish(victim, D1).passkeys.map((record) => record.label)).toEqual(['mine']);
  });

  it('refuses a chain deleting a record it does not carry here', () => {
    const victim = device('Victim', D1, [D2]);
    const home = device('Home', D1);
    const attacker = device('Attacker', D2);
    const work = addCollection(victim, 'Work');
    bind(victim, work, D2, true);
    bind(victim, work, D1, false);
    addPasskey(victim, 'personal');
    sync(victim, D1, home);
    sync(victim, D2, attacker);

    attacker.deletions.push({ kind: 'passkey', id: 'personal', deletedAt: 1e15 });
    sync(attacker, D2, victim);
    expect(ids(victim)).toEqual(['personal']);

    sync(victim, D1, home);
    expect(ids(home)).toEqual(['personal']);
    expect(home.deletions).toEqual([]);
  });
});

describe('moves between chains on a peer on both', () => {
  // A and B are on the default and Team; Work is bound to Team only.
  function setup() {
    const a = device('A', D1, [D2]);
    const b = device('B', D1, [D2]);
    const work = addCollection(a, 'Work');
    bind(a, work, D2, true);
    bind(a, work, D1, false);
    addPasskey(a, 'r');
    sync(a, D1, b);
    sync(a, D2, b);
    expect(collectionChains(b.folders, b.shares, b.chains)[work]).toEqual([D2]);
    return { a, b, work };
  }

  const folderOf = (dev: Device, id: string) => folderLookup(dev.folders)('passkey', id);
  const carries = (dev: Device, chainId: string, id: string) =>
    publish(dev, chainId).passkeys.some((record) => record.id === id);

  function move(a: Device, b: Device, to: string | null, first: string, second: string) {
    a.folders = fileRecord(a.folders, 'passkey', 'r', to, tick());
    const one = publish(a, first);
    const two = publish(a, second);
    receive(b, first, one);
    receive(b, second, two);
  }

  it.each([
    ['Team first', D2, D1],
    ['default first', D1, D2],
  ])('converges a move from the root into a Team collection, %s', (_, first, second) => {
    const { a, b, work } = setup();
    move(a, b, work, first, second);

    expect(ids(b)).toEqual(['r']);
    expect(folderOf(b, 'r')).toBe(work);
    expect(carries(b, D2, 'r')).toBe(true);
    expect(carries(b, D1, 'r')).toBe(false);
  });

  it.each([
    ['default first', D1, D2],
    ['Team first', D2, D1],
  ])('converges a move from a Team collection back to the root, %s', (_, first, second) => {
    const { a, b, work } = setup();
    move(a, b, work, D1, D2);
    expect(folderOf(b, 'r')).toBe(work);
    move(a, b, null, first, second);

    expect(ids(b)).toEqual(['r']);
    expect(folderOf(b, 'r')).toBeNull();
    expect(carries(b, D1, 'r')).toBe(true);
    expect(carries(b, D2, 'r')).toBe(false);
  });

  it('refuses a chain moving out a record it does not carry here', () => {
    const victim = device('Victim', D1, [D2]);
    const attacker = device('Attacker', D2);
    const work = addCollection(victim, 'Work');
    bind(victim, work, D2, true);
    bind(victim, work, D1, false);
    const secret = addCollection(victim, 'Secret');
    addPasskey(victim, 'personal', secret);
    sync(victim, D2, attacker);

    // Claims 'personal' left Team for Work, so the move would pull it onto Team.
    const snapshot = publish(attacker, D2);
    snapshot.share!.marks['passkey:personal'] = { off: true, at: 1e15 };
    snapshot.folders.memberships.push({
      recordKind: 'passkey',
      recordId: 'personal',
      folderId: work,
      updatedAt: 1e15,
    });
    receive(victim, D2, snapshot);

    expect(ids(victim)).toEqual(['personal']);
    expect(folderOf(victim, 'personal')).toBe(secret);
    // Nor does Team learn where it sits.
    const out = publish(victim, D2);
    expect(out.passkeys).toHaveLength(0);
    expect(out.share!.marks['passkey:personal']).toBeUndefined();
    expect(out.folders.memberships.map((entry) => entry.recordId)).not.toContain('personal');
  });
});

describe('leaving chains', () => {
  it('keeps a collection bound only to a chain left off every chain', () => {
    const a = device('A', D1, [D3]);
    const family = addCollection(a, 'Family');
    bind(a, family, D3, true);
    bind(a, family, D1, false);
    addPasskey(a, 'f1', family);
    publish(a, D3);

    a.shares = forgetChain(a.shares, D3);
    a.chains = chainSet(D1, []);
    expect(collectionChains(a.folders, a.shares, a.chains)[family]).toEqual([]);
    expect(publish(a, D1).passkeys).toHaveLength(0);
  });
});
