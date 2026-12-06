/**
 * Multi-chain selective sync: what each chain carries, and what a chain's
 * snapshot may change here. Pure, shared by the extension and the mobile app;
 * each platform stores the state and runs one sync session per chain.
 *
 * A chain is a seed and a trust boundary. Only top-level folders
 * (collections) bind to chains; subfolders and their records follow their
 * collection.
 *
 *   root ───────────────────> default chain (the first chain on this device)
 *   Work (collection) ──────> default + Team   (this device bridges them)
 *    └─ Clients ────────────> follows Work
 *   Family (collection) ────> Family only
 *
 * A collection never bound on any chain follows the default chain, like the
 * root, so a vault that never binds a collection syncs as it did before.
 *
 * Unshare is not delete. A record that leaves a chain's scope here gets an
 * 'off' mark in that chain's next snapshot, with the folder it moved to. A
 * peer on the destination chain too moves its copy; any other peer drops it
 * only when no other chain it is on still carries the record. Deletions stay
 * global: they travel on from the chain that carried the record.
 *
 * Kept per chain, by chain id:
 *   bindings   collection id -> { bound, at }   last writer wins
 *   marks      'kind:id'     -> { off, at }     last writer wins, off on ties
 *   published  record keys in the chain's scope at its last snapshot
 *   deleted    record keys whose deletion this chain carries
 *   heard      record keys this chain's peers sent, until they unshare them
 *
 * A snapshot from chain C may only touch what C carries here: it cannot move
 * a record or folder of another chain into C, cannot bind a collection this
 * device already has to C, cannot add a record outside C's collections, and
 * cannot update, unshare or delete a record here that C does not carry.
 */

import { folderLookup, folderTree, type FolderMembership, type FolderState } from './folders';
import { type SyncDeletion } from './merge';

/** Raw storage key of the per-chain share state. */
export const SHARES_STORAGE_KEY = 'sync_shares';

/** The default chain carries the root and runs the v4 bridge; extra chains do neither. */
export enum ChainRole {
  Default = 'default',
  Extra = 'extra',
}

type RecordKind = SyncDeletion['kind'];
type Entry = { id: string };

export interface Binding {
  bound: boolean;
  at: number;
}

export interface ShareMark {
  off: boolean;
  at: number;
}

export interface ChainShare {
  bindings: Record<string, Binding>;
  marks: Record<string, ShareMark>;
  published: string[];
  deleted: string[];
  heard: string[];
}

export type ShareState = Record<string, ChainShare>;

/** The chains this device is on; the default carries the root. */
export interface ChainSet {
  defaultId: string | null;
  ids: string[];
}

/** What a chain's snapshot says about sharing on that chain. */
export interface SharePayload {
  bindings: Record<string, Binding>;
  marks: Record<string, ShareMark>;
}

export interface ScopedVault<P extends Entry, T extends Entry> {
  passkeys: P[];
  totpEntries: T[];
  deletions: SyncDeletion[];
  folders: FolderState;
  share?: SharePayload;
}

/** An extra chain beside the default, as each platform stores it. */
export interface ExtraChain {
  chainId: string;
  deviceId: string;
  deviceName: string;
  label: string;
  createdAt: number;
}

type Json = Record<string, unknown>;

function isObject(value: unknown): value is Json {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function recordKey(kind: RecordKind, id: string): string {
  return `${kind}:${id}`;
}

function parseKey(key: string): { kind: RecordKind; id: string } {
  const split = key.indexOf(':');
  return { kind: key.slice(0, split) as RecordKind, id: key.slice(split + 1) };
}

// Strictly after the previous revision, even with a clock that went back.
function after(previous: number | undefined, now: number): number {
  return previous === undefined ? now : Math.max(now, previous + 1);
}

function readMap<V>(value: unknown, read: (item: Json) => V | null): Record<string, V> {
  const out: Record<string, V> = {};
  if (!isObject(value)) {
    return out;
  }
  for (const [key, item] of Object.entries(value)) {
    const parsed = isObject(item) && Number.isFinite(item.at) ? read(item) : null;
    if (parsed !== null) {
      out[key] = parsed;
    }
  }
  return out;
}

const readBinding = (item: Json): Binding | null =>
  typeof item.bound === 'boolean' ? { bound: item.bound, at: item.at as number } : null;

const readMark = (item: Json): ShareMark | null =>
  typeof item.off === 'boolean' ? { off: item.off, at: item.at as number } : null;

function strings(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === 'string')
    : [];
}

function emptyShare(): ChainShare {
  return { bindings: {}, marks: {}, published: [], deleted: [], heard: [] };
}

function readShare(value: unknown): ChainShare {
  const share = isObject(value) ? value : {};
  return {
    bindings: readMap(share.bindings, readBinding),
    marks: readMap(share.marks, readMark),
    published: strings(share.published),
    deleted: strings(share.deleted),
    heard: strings(share.heard),
  };
}

/** Share state from storage, minus anything malformed. */
export function readShares(value: unknown): ShareState {
  const out: ShareState = {};
  if (!isObject(value)) {
    return out;
  }
  for (const [chainId, share] of Object.entries(value)) {
    out[chainId] = readShare(share);
  }
  return out;
}

/** Extra chains from storage, minus malformed or repeated entries. */
export function readExtraChains(value: unknown): ExtraChain[] {
  if (!Array.isArray(value)) {
    return [];
  }
  const seen = new Set<string>();
  const out: ExtraChain[] = [];
  for (const item of value) {
    if (!isObject(item) || typeof item.chainId !== 'string' || !item.chainId) {
      continue;
    }
    if (typeof item.deviceId !== 'string' || seen.has(item.chainId)) {
      continue;
    }
    seen.add(item.chainId);
    out.push({
      ...item,
      chainId: item.chainId,
      deviceId: item.deviceId,
      deviceName: typeof item.deviceName === 'string' ? item.deviceName : '',
      label: typeof item.label === 'string' ? item.label : '',
      createdAt: Number.isFinite(item.createdAt) ? (item.createdAt as number) : 0,
    });
  }
  return out;
}

/**
 * The chains this device is on. A config saved before multi-chain sync holds
 * one chain: it becomes the default, and the only entry.
 */
export function chainSet(defaultId: string | null, extras: ExtraChain[]): ChainSet {
  const ids = defaultId ? [defaultId] : [];
  for (const extra of extras) {
    if (!ids.includes(extra.chainId)) {
      ids.push(extra.chainId);
    }
  }
  return { defaultId, ids };
}

// ==================== SCOPE ====================

interface Scope {
  /** Top-level collection of a folder, live or deleted; null when unknown. */
  top(folderId: string): string | null;
  /** Chains a collection is bound to on this device. */
  collectionChains(collectionId: string): string[];
  /** Chains a record belongs to on this device, before marks. */
  recordChains(kind: RecordKind, id: string): string[];
}

function latestFolders(state: FolderState): Map<string, FolderState['folders'][number]> {
  const byId = new Map<string, FolderState['folders'][number]>();
  for (const folder of state.folders) {
    const current = byId.get(folder.id);
    if (!current || folder.updatedAt >= current.updatedAt) {
      byId.set(folder.id, folder);
    }
  }
  return byId;
}

function hasBinding(shares: ShareState, collectionId: string): boolean {
  return Object.values(shares).some((share) => share.bindings[collectionId] !== undefined);
}

/** Chains a collection is bound to. One never bound anywhere follows the default. */
function boundChains(shares: ShareState, collectionId: string, chains: ChainSet): string[] {
  if (!hasBinding(shares, collectionId)) {
    return chains.defaultId ? [chains.defaultId] : [];
  }
  return chains.ids.filter((id) => shares[id]?.bindings[collectionId]?.bound === true);
}

function scopeOf(folders: FolderState, shares: ShareState, chains: ChainSet): Scope {
  // Live folders: the resolved tree, parents before children.
  const tops = new Map<string, string>();
  for (const node of folderTree(folders.folders)) {
    tops.set(node.id, node.parentId === null ? node.id : tops.get(node.parentId) || node.id);
  }

  // A deleted folder belongs where its nearest live ancestor does, or is a collection itself.
  const byId = latestFolders(folders);
  const top = (folderId: string): string | null => {
    if (tops.has(folderId)) {
      return tops.get(folderId)!;
    }
    let current = byId.get(folderId);
    const seen = new Set<string>();
    while (current && !seen.has(current.id)) {
      seen.add(current.id);
      const parent = current.parentId;
      if (parent === null || !byId.has(parent)) {
        return current.id;
      }
      if (tops.has(parent)) {
        return tops.get(parent)!;
      }
      current = byId.get(parent);
    }
    return current ? current.id : null;
  };

  const lookup = folderLookup(folders);
  const collectionChains = (collectionId: string) => boundChains(shares, collectionId, chains);
  const recordChains = (kind: RecordKind, id: string): string[] => {
    const folderId = lookup(kind, id);
    if (folderId === null) {
      return chains.defaultId ? [chains.defaultId] : [];
    }
    return collectionChains(top(folderId) || folderId);
  };
  return { top, collectionChains, recordChains };
}

function isOff(shares: ShareState, chainId: string, key: string): boolean {
  return shares[chainId]?.marks[key]?.off === true;
}

/**
 * The chains carrying each collection here, for the UI. A collection on two
 * or more chains bridges them: this device copies it from one to the other.
 */
export function collectionChains(
  folders: FolderState,
  shares: ShareState,
  chains: ChainSet
): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const node of folderTree(folders.folders)) {
    if (node.parentId === null) {
      out[node.id] = boundChains(shares, node.id, chains);
    }
  }
  return out;
}

/**
 * Bind a collection to a chain, or unbind it. A collection that followed the
 * default implicitly keeps the default as an explicit binding first, so
 * binding it to another chain does not take it off the default.
 */
export function bindCollection(
  shares: ShareState,
  collectionId: string,
  chainId: string,
  bound: boolean,
  chains: ChainSet,
  now = Date.now()
): ShareState {
  const next: ShareState = { ...shares };
  const write = (id: string, value: boolean) => {
    const share = next[id] ?? emptyShare();
    const previous = share.bindings[collectionId]?.at;
    next[id] = {
      ...share,
      bindings: { ...share.bindings, [collectionId]: { bound: value, at: after(previous, now) } },
    };
  };
  if (!hasBinding(shares, collectionId) && chains.defaultId) {
    write(chains.defaultId, true);
  }
  write(chainId, bound);
  return next;
}

/**
 * Forget what a chain this device left carried. Its bindings stay, so a
 * collection bound to it alone stays off every chain rather than falling
 * back to the default.
 */
export function forgetChain(shares: ShareState, chainId: string): ShareState {
  const share = shares[chainId];
  if (!share) {
    return shares;
  }
  return { ...shares, [chainId]: { ...emptyShare(), bindings: share.bindings } };
}

// ==================== OUTGOING ====================

/**
 * What chain `chainId` carries from this vault. Records that left the
 * chain's scope since its last snapshot get an 'off' mark; records that came
 * back after one get it turned on. Returns the snapshot and the share state
 * to store.
 */
export function scopeOutgoing<P extends Entry, T extends Entry>(
  vault: ScopedVault<P, T>,
  shares: ShareState,
  chains: ChainSet,
  chainId: string,
  now = Date.now()
): { contents: ScopedVault<P, T>; shares: ShareState } {
  const scope = scopeOf(vault.folders, shares, chains);
  const share = readShare(shares[chainId]);
  const marks = { ...share.marks };
  const inScope = (kind: RecordKind, id: string) => scope.recordChains(kind, id).includes(chainId);

  const present = new Set<string>();
  const current = new Set<string>();
  for (const [kind, records] of [
    ['passkey', vault.passkeys],
    ['totp', vault.totpEntries],
  ] as Array<[RecordKind, Entry[]]>) {
    for (const record of records) {
      const key = recordKey(kind, record.id);
      present.add(key);
      if (inScope(kind, record.id)) {
        current.add(key);
      }
    }
  }

  // Left the scope here: unshare. Came back after an unshare: share again.
  const previous = new Set(share.published);
  for (const key of previous) {
    if (!current.has(key) && present.has(key) && marks[key]?.off !== true) {
      marks[key] = { off: true, at: after(marks[key]?.at, now) };
    }
  }
  for (const key of current) {
    if (!previous.has(key) && marks[key]?.off === true) {
      marks[key] = { off: false, at: after(marks[key].at, now) };
    }
  }
  const carried = (kind: RecordKind, id: string) => {
    const key = recordKey(kind, id);
    return current.has(key) && marks[key]?.off !== true;
  };

  const isDefault = chainId === chains.defaultId;
  const folderOnChain = (folderId: string | null): boolean => {
    if (folderId === null) {
      return isDefault;
    }
    return scope.collectionChains(scope.top(folderId) || folderId).includes(chainId);
  };
  const folders = vault.folders.folders.filter((folder) => folderOnChain(folder.id));

  // A record unshared here still sends where it went, so a peer on both
  // chains moves it instead of dropping it, whichever snapshot comes first.
  const memberships = vault.folders.memberships.filter((entry) => {
    const key = recordKey(entry.recordKind, entry.recordId);
    if (!present.has(key)) {
      return folderOnChain(entry.folderId);
    }
    return carried(entry.recordKind, entry.recordId) || marks[key]?.off === true;
  });

  // A deletion goes where its record went. The default also carries those of
  // records no chain ever carried, as it did before chains.
  const deleted = new Set(share.deleted);
  const elsewhere = new Set<string>();
  for (const [id, other] of Object.entries(shares)) {
    if (id !== chainId) {
      [...other.published, ...other.deleted].forEach((key) => elsewhere.add(key));
    }
  }
  const deletions = vault.deletions.filter((deletion) => {
    const key = recordKey(deletion.kind, deletion.id);
    if (previous.has(key) || deleted.has(key)) {
      deleted.add(key);
      return true;
    }
    return isDefault && !elsewhere.has(key);
  });

  // Collections that follow the default implicitly travel with an explicit binding.
  const bindings = { ...share.bindings };
  if (isDefault) {
    for (const folder of folders) {
      if (folder.parentId === null && !hasBinding(shares, folder.id)) {
        bindings[folder.id] = { bound: true, at: 0 };
      }
    }
  }

  const nextShare: ChainShare = {
    ...share,
    marks,
    published: [...current],
    deleted: [...deleted],
  };
  return {
    contents: {
      passkeys: vault.passkeys.filter((record) => carried('passkey', record.id)),
      totpEntries: vault.totpEntries.filter((record) => carried('totp', record.id)),
      deletions,
      folders: { folders, memberships },
      share: { bindings, marks },
    },
    shares: { ...shares, [chainId]: nextShare },
  };
}

// ==================== INCOMING ====================

export interface IncomingScope<P extends Entry, T extends Entry> {
  passkeys: P[];
  totpEntries: T[];
  deletions: SyncDeletion[];
  folders: FolderState;
  /** Local records to drop: unshared from this chain, carried by no other. */
  drop: Array<{ kind: RecordKind; id: string }>;
  shares: ShareState;
}

// Newer wins; on equal times `prefer` decides (unbind, unshare).
function newerOf<V extends { at: number }>(
  current: V | undefined,
  incoming: V,
  prefer: (value: V) => boolean
): V {
  if (!current || incoming.at > current.at) {
    return incoming;
  }
  if (incoming.at === current.at && prefer(incoming) && !prefer(current)) {
    return incoming;
  }
  return current;
}

/**
 * What a snapshot from chain `chainId` may merge here. Returns the records,
 * deletions and folder entries to merge as usual, records to drop, and the
 * share state to store.
 */
export function scopeIncoming<P extends Entry, T extends Entry>(
  local: { passkeys: Entry[]; totpEntries: Entry[]; folders: FolderState },
  remote: ScopedVault<P, T>,
  shares: ShareState,
  chains: ChainSet,
  chainId: string
): IncomingScope<P, T> {
  const share = readShare(shares[chainId]);
  const payload = remote.share ?? { bindings: {}, marks: {} };
  const known = new Set(local.folders.folders.map((folder) => folder.id));
  const isDefault = chainId === chains.defaultId;

  // A chain binds only a collection new to this device. It may unbind one it
  // carries here, including one that follows the default implicitly.
  const bindings = { ...share.bindings };
  for (const [id, binding] of Object.entries(readMap(payload.bindings, readBinding))) {
    if (!bindings[id] && known.has(id)) {
      const implicitHere = isDefault && !hasBinding(shares, id);
      if (binding.bound || !implicitHere) {
        continue;
      }
    }
    bindings[id] = newerOf(bindings[id], binding, (value) => !value.bound);
  }

  const present = new Set<string>();
  for (const record of local.passkeys) present.add(recordKey('passkey', record.id));
  for (const record of local.totpEntries) present.add(recordKey('totp', record.id));

  // What this chain carries here before the snapshot: its scope under the old
  // bindings or the new, what it last published, and what its peers sent.
  const bound: ShareState = { ...shares, [chainId]: { ...share, bindings } };
  const held = scopeOf(local.folders, shares, chains);
  const before = scopeOf(local.folders, bound, chains);
  const carriedHere = (key: string) => {
    const { kind, id } = parseKey(key);
    return (
      held.recordChains(kind, id).includes(chainId) ||
      before.recordChains(kind, id).includes(chainId) ||
      share.published.includes(key) ||
      share.heard.includes(key)
    );
  };

  // Marks: a chain cannot unshare a record here that it does not carry.
  const marks = { ...share.marks };
  const turnedOff: string[] = [];
  for (const [key, mark] of Object.entries(readMap(payload.marks, readMark))) {
    if (mark.off && present.has(key) && !carriedHere(key)) {
      continue;
    }
    const previous = marks[key];
    marks[key] = newerOf(previous, mark, (value) => value.off);
    if (marks[key].off && previous?.off !== true) {
      turnedOff.push(key);
    }
  }

  // Deletions: only of records this chain carries here. The default also
  // takes those of records no chain here knows of, as it did before chains.
  const elsewhere = new Set<string>();
  for (const [id, other] of Object.entries(shares)) {
    if (id !== chainId) {
      [...other.published, ...other.heard, ...other.deleted].forEach((key) => elsewhere.add(key));
    }
  }
  const deleted = new Set(share.deleted);
  const deletions = remote.deletions.filter((deletion) => {
    if (!deletion || typeof deletion.id !== 'string') {
      return false;
    }
    const key = recordKey(deletion.kind, deletion.id);
    if (present.has(key)) {
      return carriedHere(key);
    }
    return carriedHere(key) || deleted.has(key) || (isDefault && !elsewhere.has(key));
  });
  deletions.forEach((deletion) => deleted.add(recordKey(deletion.kind, deletion.id)));

  const nextShare: ChainShare = { ...share, bindings, marks, deleted: [...deleted] };
  const next: ShareState = { ...shares, [chainId]: nextShare };

  // Folders: only within this chain's collections, here and in the snapshot.
  const theirs = scopeOf(remote.folders, next, chains);
  const onChain = (scope: Scope, folderId: string) =>
    scope.collectionChains(scope.top(folderId) || folderId).includes(chainId);
  const folders = remote.folders.folders.filter(
    (folder) => onChain(theirs, folder.id) && (!known.has(folder.id) || onChain(before, folder.id))
  );

  // Memberships: only records this chain carries here, only into its
  // collections. A record it unshares may follow its move to a folder this
  // device has, so a device on both chains moves it rather than strands it.
  const merged: FolderState = {
    folders: [...local.folders.folders, ...folders],
    memberships: local.folders.memberships,
  };
  const after = scopeOf(merged, next, chains);
  const memberships = remote.folders.memberships.filter((entry: FolderMembership) => {
    const key = recordKey(entry.recordKind, entry.recordId);
    if (present.has(key) && marks[key]?.off === true) {
      return carriedHere(key) && (entry.folderId === null || known.has(entry.folderId));
    }
    const target = entry.folderId === null ? isDefault : onChain(after, entry.folderId);
    if (!target) {
      return false;
    }
    return (
      !present.has(key) || before.recordChains(entry.recordKind, entry.recordId).includes(chainId)
    );
  });

  // Records: none unshared on this chain; one this device has only if the
  // chain carries it here; a new one only into this chain's scope.
  const filed = scopeOf(
    { folders: merged.folders, memberships: [...local.folders.memberships, ...memberships] },
    next,
    chains
  );
  const accept = (kind: RecordKind, id: string) => {
    const key = recordKey(kind, id);
    if (marks[key]?.off === true) {
      return false;
    }
    return present.has(key) ? carriedHere(key) : filed.recordChains(kind, id).includes(chainId);
  };

  // Unshared here: drop a copy no other chain carries. Another chain carries
  // a record in its scope once this snapshot's moves apply, or one its peers
  // sent, until it unshares it.
  const carries = (other: string, key: string) => {
    if (isOff(next, other, key)) {
      return false;
    }
    const { kind, id } = parseKey(key);
    return (
      filed.recordChains(kind, id).includes(other) || readShare(shares[other]).heard.includes(key)
    );
  };
  const drop: IncomingScope<P, T>['drop'] = [];
  for (const key of turnedOff) {
    if (!present.has(key) || !carriedHere(key)) {
      continue;
    }
    if (!chains.ids.some((other) => other !== chainId && carries(other, key))) {
      drop.push(parseKey(key));
    }
  }

  const passkeys = remote.passkeys.filter((record) => accept('passkey', record.id));
  const totpEntries = remote.totpEntries.filter((record) => accept('totp', record.id));
  const heard = new Set(share.heard.filter((key) => !turnedOff.includes(key)));
  passkeys.forEach((record) => heard.add(recordKey('passkey', record.id)));
  totpEntries.forEach((record) => heard.add(recordKey('totp', record.id)));
  next[chainId] = { ...nextShare, heard: [...heard] };

  return {
    passkeys,
    totpEntries,
    deletions,
    folders: { folders, memberships },
    drop,
    shares: next,
  };
}
