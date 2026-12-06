/**
 * Folders: a single-parent tree at most MAX_FOLDER_DEPTH deep, and a
 * membership map that files passkeys and TOTP entries into it. Shared by the
 * extension and the mobile app; storage stays with each platform.
 *
 *   folders      { id, name, parentId | null, createdAt, updatedAt, deleted? }
 *   memberships  { recordKind, recordId, folderId | null, updatedAt }
 *
 *   root ─┬─ Work (1) ── Clients (2) ── Acme (3) ── Logins (4)
 *         └─ Personal (1)
 *
 * Membership lives apart from the records, so a client that predates folders
 * can rewrite a record without erasing where it is filed. A record with no
 * entry, or with folderId null, sits at the root.
 *
 * Both collections merge per key, last writer wins, equal timestamps resolved
 * by the canonical order mergeRecords uses, so devices converge whatever the
 * delivery order. A deleted folder stays as a tombstone that keeps its parent.
 *
 * Concurrent edits can merge into a state no single device would write:
 * members of a deleted folder, a cycle (A moved under B while B moved under
 * A), a branch deeper than the cap. folderTree() resolves these in the view,
 * as a pure function of the merged state, so devices agree without writing
 * repairs back:
 *
 *   - a deleted or unknown parent resolves to the nearest live ancestor, or the root
 *   - a cycle is cut at its most recently edited folder, which goes to the root
 *   - a folder below the cap is lifted beside its deepest allowed ancestor
 */

import { canonical, type SyncDeletion } from './merge';

export const MAX_FOLDER_DEPTH = 4;
const MAX_NAME_LENGTH = 64;
const ID_BYTES = 16;

/** Raw storage key: the extension without a PIN, and the mobile app's localStorage. */
export const FOLDERS_STORAGE_KEY = 'vault_folders';

type RecordKind = SyncDeletion['kind'];
const RECORD_KINDS: RecordKind[] = ['passkey', 'totp'];

export interface VaultFolder {
  id: string;
  name: string;
  parentId: string | null;
  createdAt: number;
  updatedAt: number;
  deleted?: boolean;
}

export interface FolderMembership {
  recordKind: RecordKind;
  recordId: string;
  folderId: string | null;
  updatedAt: number;
}

export interface FolderState {
  folders: VaultFolder[];
  memberships: FolderMembership[];
}

/** A live folder as shown: its resolved parent and depth (1 at the top). */
export interface FolderNode {
  id: string;
  name: string;
  parentId: string | null;
  depth: number;
}

export enum FolderErrorCode {
  Name = 'name',
  Missing = 'missing',
  Depth = 'depth',
  Cycle = 'cycle',
}

const ERROR_MESSAGES: Record<FolderErrorCode, string> = {
  [FolderErrorCode.Name]: 'Folder name is required',
  [FolderErrorCode.Missing]: 'Folder not found',
  [FolderErrorCode.Depth]: `Folders nest at most ${MAX_FOLDER_DEPTH} levels deep`,
  [FolderErrorCode.Cycle]: 'A folder cannot move into itself',
};

export class FolderError extends Error {
  readonly code: FolderErrorCode;

  constructor(code: FolderErrorCode) {
    super(ERROR_MESSAGES[code]);
    this.name = 'FolderError';
    this.code = code;
  }
}

type Json = Record<string, unknown>;

function isObject(value: unknown): value is Json {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

// Unknown fields pass through untouched, so a newer client's additions survive.
function asFolder(value: unknown): VaultFolder | null {
  if (!isObject(value)) {
    return null;
  }
  const { id, name, parentId, createdAt, updatedAt } = value;
  if (typeof id !== 'string' || !id || typeof name !== 'string') {
    return null;
  }
  if (!Number.isFinite(createdAt) || !Number.isFinite(updatedAt)) {
    return null;
  }

  // A folder naming itself as parent would be a cycle of one.
  const parent = typeof parentId === 'string' && parentId && parentId !== id ? parentId : null;
  return { ...value, parentId: parent } as unknown as VaultFolder;
}

function asMembership(value: unknown): FolderMembership | null {
  if (!isObject(value)) {
    return null;
  }
  const { recordKind, recordId, folderId, updatedAt } = value;
  if (!RECORD_KINDS.includes(recordKind as RecordKind)) {
    return null;
  }
  if (typeof recordId !== 'string' || !recordId || !Number.isFinite(updatedAt)) {
    return null;
  }

  const folder = typeof folderId === 'string' && folderId ? folderId : null;
  return { ...value, folderId: folder } as unknown as FolderMembership;
}

function listOf<T>(value: unknown, read: (item: unknown) => T | null): T[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.map(read).filter((item): item is T => item !== null);
}

/** Folder state from storage, a backup or a peer, minus anything malformed. */
export function readFolderState(value: unknown): FolderState {
  const state = isObject(value) ? value : {};
  return {
    folders: listOf(state.folders, asFolder),
    memberships: listOf(state.memberships, asMembership),
  };
}

function memberKey(kind: RecordKind, recordId: string): string {
  return `${kind}:${recordId}`;
}

function folderKey(folder: VaultFolder): string {
  return folder.id;
}

function entryKey(entry: FolderMembership): string {
  return memberKey(entry.recordKind, entry.recordId);
}

// Equal timestamps resolve deterministically, regardless of delivery order.
function isNewer(incoming: { updatedAt: number }, current: { updatedAt: number }): boolean {
  if (incoming.updatedAt !== current.updatedAt) {
    return incoming.updatedAt > current.updatedAt;
  }
  return canonical(incoming) > canonical(current);
}

function latestByKey<T extends { updatedAt: number }>(
  items: T[],
  keyOf: (item: T) => string
): Map<string, T> {
  const winners = new Map<string, T>();
  for (const item of items) {
    const current = winners.get(keyOf(item));
    if (!current || isNewer(item, current)) {
      winners.set(keyOf(item), item);
    }
  }
  return winners;
}

/** Last writer wins per folder id and per record, tombstones included. */
export function mergeFolderState(local: unknown, remote: unknown): FolderState {
  const mine = readFolderState(local);
  const theirs = readFolderState(remote);
  return {
    folders: [...latestByKey([...mine.folders, ...theirs.folders], folderKey).values()],
    memberships: [...latestByKey([...mine.memberships, ...theirs.memberships], entryKey).values()],
  };
}

/** Nearest live folder at or above `id`, through deleted ones. Unknown or looping: the root. */
function liveAncestor(byId: Map<string, VaultFolder>, id: string | null): string | null {
  const seen = new Set<string>();
  let current = id;
  while (current !== null && !seen.has(current)) {
    const folder = byId.get(current);
    if (!folder) {
      return null;
    }
    if (folder.deleted !== true) {
      return current;
    }
    seen.add(current);
    current = folder.parentId;
  }
  return null;
}

/**
 * Each folder has one parent, so cycles are disjoint. Cut each at its most
 * recently edited folder: the move that a device seeing both edits in order
 * would have refused.
 */
function breakCycles(parents: Map<string, string | null>, byId: Map<string, VaultFolder>): void {
  const done = new Set<string>();
  for (const start of parents.keys()) {
    const path: string[] = [];
    let current: string | null = start;
    while (current !== null && !done.has(current) && !path.includes(current)) {
      path.push(current);
      current = parents.get(current) ?? null;
    }

    if (current !== null && path.includes(current)) {
      const cycle = path.slice(path.indexOf(current));
      const latest = cycle.reduce((a, b) => (isNewer(byId.get(b), byId.get(a)) ? b : a));
      parents.set(latest, null);
    }
    path.forEach((id) => done.add(id));
  }
}

/** Depths top-down; a folder under a full-depth parent sits beside that parent instead. */
function placeFolders(
  parents: Map<string, string | null>
): Map<string, { parentId: string | null; depth: number }> {
  const placed = new Map<string, { parentId: string | null; depth: number }>();
  for (const start of parents.keys()) {
    const chain: string[] = [];
    let current: string | null = start;
    while (current !== null && !placed.has(current)) {
      chain.push(current);
      current = parents.get(current) ?? null;
    }

    for (const id of chain.reverse()) {
      const parentId = parents.get(id) ?? null;
      const above = parentId === null ? null : placed.get(parentId);
      if (!above) {
        placed.set(id, { parentId: null, depth: 1 });
        continue;
      }
      if (above.depth < MAX_FOLDER_DEPTH) {
        placed.set(id, { parentId, depth: above.depth + 1 });
        continue;
      }
      placed.set(id, { parentId: above.parentId, depth: above.depth });
    }
  }
  return placed;
}

function byName(a: VaultFolder, b: VaultFolder): number {
  return a.name.localeCompare(b.name) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
}

/** Live folders in display order (each parent before its children, siblings by name). */
export function folderTree(folders: VaultFolder[]): FolderNode[] {
  const byId = latestByKey(folders, folderKey);
  const live = [...byId.values()].filter((folder) => folder.deleted !== true);
  const parents = new Map(live.map((folder) => [folder.id, liveAncestor(byId, folder.parentId)]));
  breakCycles(parents, byId);
  const placed = placeFolders(parents);

  const children = new Map<string | null, VaultFolder[]>();
  for (const folder of live) {
    const parentId = placed.get(folder.id).parentId;
    children.set(parentId, [...(children.get(parentId) || []), folder]);
  }

  // Depth is capped, so this recursion is too.
  const ordered: FolderNode[] = [];
  const visit = (parentId: string | null): void => {
    for (const folder of (children.get(parentId) || []).sort(byName)) {
      const { depth } = placed.get(folder.id);
      ordered.push({ id: folder.id, name: folder.name, parentId, depth });
      visit(folder.id);
    }
  };
  visit(null);
  return ordered;
}

/** A folder's id and every live folder below it, e.g. to filter a list. */
export function folderScope(folders: VaultFolder[], folderId: string): Set<string> {
  const scope = new Set([folderId]);
  // Pre-order: every parent is seen before its children.
  for (const node of folderTree(folders)) {
    if (node.parentId !== null && scope.has(node.parentId)) {
      scope.add(node.id);
    }
  }
  return scope;
}

/** The live folder each record sits in; null is the root. */
export function folderLookup(
  state: FolderState
): (kind: RecordKind, recordId: string) => string | null {
  const byId = latestByKey(state.folders, folderKey);
  const filed = new Map<string, string | null>();
  for (const [key, entry] of latestByKey(state.memberships, entryKey)) {
    filed.set(key, liveAncestor(byId, entry.folderId));
  }
  return (kind, recordId) => filed.get(memberKey(kind, recordId)) ?? null;
}

// ==================== EDITS ====================
// Each returns a new state, or throws FolderError and leaves the old one alone.

function newFolderId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(ID_BYTES));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

// Strictly after the previous revision, even with a clock that went back.
function revisionAfter(previous: number, now: number): number {
  return Number.isFinite(previous) ? Math.max(now, previous + 1) : now;
}

function cleanName(name: string): string {
  const trimmed = String(name ?? '')
    .trim()
    .slice(0, MAX_NAME_LENGTH);
  if (!trimmed) {
    throw new FolderError(FolderErrorCode.Name);
  }
  return trimmed;
}

function nodeOf(tree: FolderNode[], id: string): FolderNode {
  const node = tree.find((item) => item.id === id);
  if (!node) {
    throw new FolderError(FolderErrorCode.Missing);
  }
  return node;
}

function liveFolder(state: FolderState, id: string): VaultFolder {
  const folder = latestByKey(state.folders, folderKey).get(id);
  if (!folder || folder.deleted === true) {
    throw new FolderError(FolderErrorCode.Missing);
  }
  return folder;
}

function withFolder(state: FolderState, folder: VaultFolder): FolderState {
  const others = state.folders.filter((item) => item.id !== folder.id);
  return { ...state, folders: [...others, folder] };
}

function withEntry(state: FolderState, entry: FolderMembership): FolderState {
  const key = entryKey(entry);
  const others = state.memberships.filter((item) => entryKey(item) !== key);
  return { ...state, memberships: [...others, entry] };
}

export function createFolder(
  state: FolderState,
  name: string,
  parentId: string | null,
  now = Date.now()
): FolderState {
  const label = cleanName(name);
  const parentDepth = parentId === null ? 0 : nodeOf(folderTree(state.folders), parentId).depth;
  if (parentDepth >= MAX_FOLDER_DEPTH) {
    throw new FolderError(FolderErrorCode.Depth);
  }

  const folder: VaultFolder = {
    id: newFolderId(),
    name: label,
    parentId,
    createdAt: now,
    updatedAt: now,
  };
  return { ...state, folders: [...state.folders, folder] };
}

export function renameFolder(
  state: FolderState,
  id: string,
  name: string,
  now = Date.now()
): FolderState {
  const folder = liveFolder(state, id);
  const label = cleanName(name);
  return withFolder(state, {
    ...folder,
    name: label,
    updatedAt: revisionAfter(folder.updatedAt, now),
  });
}

/** Refuses a move into the folder's own subtree, or one that would push it past the cap. */
export function moveFolder(
  state: FolderState,
  id: string,
  parentId: string | null,
  now = Date.now()
): FolderState {
  const tree = folderTree(state.folders);
  const node = nodeOf(tree, id);
  const subtree = folderScope(state.folders, id);
  if (parentId !== null && subtree.has(parentId)) {
    throw new FolderError(FolderErrorCode.Cycle);
  }

  // e.g. a two-level subtree fits under a parent at depth 2 or less.
  const parentDepth = parentId === null ? 0 : nodeOf(tree, parentId).depth;
  const deepest = Math.max(
    ...tree.filter((item) => subtree.has(item.id)).map((item) => item.depth)
  );
  if (parentDepth + deepest - node.depth + 1 > MAX_FOLDER_DEPTH) {
    throw new FolderError(FolderErrorCode.Depth);
  }

  const folder = liveFolder(state, id);
  return withFolder(state, {
    ...folder,
    parentId,
    updatedAt: revisionAfter(folder.updatedAt, now),
  });
}

/**
 * Leaves a tombstone under the folder's current parent. Its records and
 * subfolders then resolve to that parent, including any a peer files there
 * before it hears of the deletion.
 */
export function deleteFolder(state: FolderState, id: string, now = Date.now()): FolderState {
  const node = nodeOf(folderTree(state.folders), id);
  const folder = liveFolder(state, id);
  return withFolder(state, {
    ...folder,
    parentId: node.parentId,
    deleted: true,
    updatedAt: revisionAfter(folder.updatedAt, now),
  });
}

/** File a record in a folder, or at the root with null. Unfiling an unfiled record is a no-op. */
export function fileRecord(
  state: FolderState,
  kind: RecordKind,
  recordId: string,
  folderId: string | null,
  now = Date.now()
): FolderState {
  if (folderId !== null) {
    nodeOf(folderTree(state.folders), folderId);
  }
  const current = latestByKey(state.memberships, entryKey).get(memberKey(kind, recordId));
  if (!current && folderId === null) {
    return state;
  }

  return withEntry(state, {
    recordKind: kind,
    recordId,
    folderId,
    updatedAt: revisionAfter(current?.updatedAt ?? NaN, now),
  });
}

/**
 * Bring a backup's folders into the vault. Like a restored record, a folder
 * the vault lacks or has deleted comes back, and a restored record goes back
 * to the folder it had; both outrank the vault's own later deletion. Folders
 * the vault still has keep the vault's version. A backup tombstone the vault
 * lacks is kept as it is, so what was filed under it still resolves to its
 * parent. A record that was not
 * restored only takes the backup's filing when the vault has none for it.
 */
export function restoreFolders(
  local: FolderState,
  backup: FolderState,
  restored: (kind: RecordKind, recordId: string) => boolean,
  now = Date.now()
): FolderState {
  const folders = latestByKey(local.folders, folderKey);
  for (const folder of latestByKey(backup.folders, folderKey).values()) {
    const current = folders.get(folder.id);

    // A tombstone routes the deleted folder's records and subfolders to its parent.
    if (folder.deleted === true) {
      if (!current) {
        folders.set(folder.id, folder);
      }
      continue;
    }
    if (current && current.deleted !== true) {
      continue;
    }
    const previous = Math.max(folder.updatedAt, current?.updatedAt ?? -Infinity);
    folders.set(folder.id, { ...folder, updatedAt: revisionAfter(previous, now) });
  }

  const entries = latestByKey(local.memberships, entryKey);
  for (const [key, entry] of latestByKey(backup.memberships, entryKey)) {
    const current = entries.get(key);
    if (restored(entry.recordKind, entry.recordId)) {
      const previous = Math.max(entry.updatedAt, current?.updatedAt ?? -Infinity);
      entries.set(key, { ...entry, updatedAt: revisionAfter(previous, now) });
      continue;
    }
    if (!current) {
      entries.set(key, entry);
    }
  }

  return { folders: [...folders.values()], memberships: [...entries.values()] };
}
