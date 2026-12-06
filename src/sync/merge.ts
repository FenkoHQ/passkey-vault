import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex } from '@noble/hashes/utils';
import { BackupFields, carryBackupFields } from './backup-flags';
import { stampEdit } from './hlc';

export const SYNC_DELETIONS_KEY = 'sync_deletions';

export interface SyncDeletion {
  kind: 'passkey' | 'totp';
  id: string;
  deletedAt: number;
}

interface SyncRecord extends BackupFields {
  id: string;
  createdAt: number;
  updatedAt?: number;
  counter?: number;
  hlc?: string;
  algorithm?: unknown;
}

/**
 * Optional ordering applied before the timestamp rules. Each hook decides
 * with true or false, or returns null to fall back to updatedAt.
 */
export interface RecordOrder {
  /** Whether the incoming revision replaces the current one. */
  newer(incoming: SyncRecord, current: SyncRecord): boolean | null;
  /** Whether the deletion removes the record. */
  deletes(deletion: SyncDeletion, record: SyncRecord): boolean | null;
}

/**
 * A record brought back by an import or restore, as a local edit: it lands
 * after its own deletions and after `current`, the copy it replaces here.
 */
export function restoreRecord<T extends SyncRecord>(
  record: T,
  deletions: SyncDeletion[],
  kind: SyncDeletion['kind'],
  current?: SyncRecord
): T {
  const previous: Array<Pick<SyncRecord, 'createdAt' | 'updatedAt' | 'hlc'>> = current
    ? [current]
    : [];
  for (const deletion of deletions) {
    if (deletion.kind === kind && deletion.id === record.id) {
      previous.push({ createdAt: deletion.deletedAt });
    }
  }
  return stampEdit(record, previous);
}

export function mergeDeletions(local: SyncDeletion[], remote: SyncDeletion[]): SyncDeletion[] {
  const entries = new Map<string, SyncDeletion>();
  for (const item of [...local, ...remote]) {
    if (
      !item ||
      !['passkey', 'totp'].includes(item.kind) ||
      typeof item.id !== 'string' ||
      !Number.isFinite(item.deletedAt)
    ) {
      continue;
    }
    const key = `${item.kind}:${item.id}`;
    if (item.deletedAt > (entries.get(key)?.deletedAt ?? -Infinity)) {
      entries.set(key, item);
    }
  }
  // Keep deletion records: an offline peer can return after any length of time.
  return [...entries.values()];
}

// ASCII encoding gives JS, Java and Swift the same ordering, including Unicode
// keys and fractional numbers. Counters merge separately from record revisions.
export function canonical(value: unknown): string {
  if (value === null || value === undefined) {
    return 'n';
  }
  if (typeof value === 'boolean') {
    return value ? 'b1' : 'b0';
  }
  if (typeof value === 'number') {
    const bytes = new Uint8Array(8);
    new DataView(bytes.buffer).setFloat64(0, value === 0 ? 0 : value);
    return 'd' + Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }
  if (typeof value === 'string') {
    let encoded = 's';
    for (let i = 0; i < value.length; i++) {
      encoded += value.charCodeAt(i).toString(16).padStart(4, '0');
    }
    return encoded + ';';
  }
  if (Array.isArray(value)) {
    return '[' + value.map(canonical).join('') + ']';
  }
  const object = value as Record<string, unknown>;
  return (
    '{' +
    Object.keys(object)
      .sort()
      .filter((key) => object[key] !== undefined)
      .map((key) => canonical(key) + canonical(object[key]))
      .join('') +
    '}'
  );
}

// Device-local fields and the separately merged counter.
function stableFields(record: SyncRecord): Record<string, unknown> {
  const value = { ...record } as Record<string, unknown>;
  delete value.counter;
  delete value.syncSource;
  delete value.syncTimestamp;
  return value;
}

function recordOrder(record: SyncRecord): string {
  return canonical(stableFields(record));
}

function isNewer(incoming: SyncRecord, current: SyncRecord, order?: RecordOrder): boolean {
  const decided = order ? order.newer(incoming, current) : null;
  if (decided !== null) {
    return decided;
  }

  const currentTime = current.updatedAt ?? current.createdAt;
  const incomingTime = incoming.updatedAt ?? incoming.createdAt;
  // Equal timestamps resolve deterministically, regardless of delivery order.
  return (
    incomingTime > currentTime ||
    (incomingTime === currentTime && recordOrder(incoming) > recordOrder(current))
  );
}

/**
 * A passkey's key type never changes. A copy from a build that predates the
 * field (a v4 peer, a native store) must not erase it from the other copy.
 */
function carryAlgorithm<T extends SyncRecord>(winner: T, other: T): T {
  if (winner.algorithm !== undefined || other.algorithm === undefined) {
    return winner;
  }
  return { ...winner, algorithm: other.algorithm };
}

export function mergeRecords<T extends SyncRecord>(
  local: T[],
  remote: T[],
  deletions: SyncDeletion[],
  kind: SyncDeletion['kind'],
  order?: RecordOrder
): T[] {
  const records = new Map(local.map((item) => [item.id, item]));
  for (const incoming of remote) {
    const current = records.get(incoming.id);
    if (!current) {
      records.set(incoming.id, incoming);
      continue;
    }
    const newer = isNewer(incoming, current, order);
    const [winner, other] = newer ? [incoming, current] : [current, incoming];
    records.set(incoming.id, {
      ...carryAlgorithm(carryBackupFields(winner, other), other),
      counter: Math.max(current.counter || 0, incoming.counter || 0),
    });
  }
  for (const deletion of deletions) {
    if (deletion.kind !== kind) {
      continue;
    }
    const record = records.get(deletion.id);
    if (!record) {
      continue;
    }
    const decided = order ? order.deletes(deletion, record) : null;
    const older = (record.updatedAt ?? record.createdAt) <= deletion.deletedAt;
    if (decided === true || (decided === null && older)) {
      records.delete(deletion.id);
    }
  }
  return [...records.values()];
}

/** Records both sides hold in different revisions: what a merge has to resolve. */
export function countConflicts(local: SyncRecord[], remote: SyncRecord[]): number {
  const byId = new Map(local.map((record) => [record.id, recordOrder(record)]));
  return remote.filter((record) => {
    const current = byId.get(record.id);
    return current !== undefined && current !== recordOrder(record);
  }).length;
}

interface DigestInput {
  passkeys: SyncRecord[];
  totpEntries: SyncRecord[];
  deletions?: SyncDeletion[];
  folders?: { folders: { id: string }[]; memberships: { recordKind: string; recordId: string }[] };
}

function sortedBy<T>(items: T[], keyOf: (item: T) => string): T[] {
  return [...items].sort((a, b) => (keyOf(a) < keyOf(b) ? -1 : keyOf(a) > keyOf(b) ? 1 : 0));
}

/**
 * SHA-256 over the canonical form of the vault, every collection sorted by
 * key, so two devices holding the same state get the same hex digest
 * whatever order they stored it in. Device-local fields are left out.
 */
export function vaultDigest(vault: DigestInput): string {
  const byId = (item: { id: string }) => item.id;
  const value = {
    passkeys: sortedBy(vault.passkeys, byId).map(stableFields),
    totpEntries: sortedBy(vault.totpEntries, byId).map(stableFields),
    deletions: sortedBy(vault.deletions ?? [], (d) => `${d.kind}:${d.id}`),
    folders: sortedBy(vault.folders?.folders ?? [], byId),
    memberships: sortedBy(vault.folders?.memberships ?? [], (m) => `${m.recordKind}:${m.recordId}`),
  };
  return bytesToHex(sha256(new TextEncoder().encode(canonical(value))));
}
