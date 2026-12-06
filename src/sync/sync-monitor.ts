/**
 * Local sync monitoring. Nothing here leaves the device.
 *
 *   relay sockets ──state / sent / OK──> relay health (memory only)
 *   SyncSessionV5 ──note──────────────> journal, peers seen, divergence ──save──> at rest
 *   UI <──report── relay health, peers, alerts, journal
 *
 * The journal is append-only and capped: the oldest entries go first. An
 * entry holds a kind, a time, counts, a device id prefix (device ids are
 * public: derived from public keys), a relay host and a NIP-01 rejection
 * code. Every entry passes cleanEntry, which drops any other field, so no
 * rpId, account name, digest or key reaches it.
 *
 * The record saved at rest also holds when each peer was last seen, since
 * when each one has differed, and new devices the user has not dismissed.
 * Platforms store it like vault records.
 */

import { SYNC_HEARTBEAT_MS } from './protocol';

export const SYNC_JOURNAL_KEY = 'sync_journal';
export const MAX_JOURNAL_ENTRIES = 500;
/** A peer still active this long after it first differed raises an alert. */
export const DIVERGENCE_ALERT_MS = 30 * 60 * 1000;
/** A write no relay has accepted for this long raises an alert. */
export const WRITE_ALERT_MS = 5 * 60 * 1000;

const JOURNAL_SCHEMA = 1;
const DEVICE_PREFIX = 8;
const MAX_JOINS = 32;
const MAX_IN_FLIGHT = 256;
const MAX_REASON = 120;
const RTT_WEIGHT = 0.3;
// An online peer publishes at least a request every heartbeat. A longer
// silence, with room for a missed beat, means it was offline.
const ONLINE_GAP_MS = 3 * SYNC_HEARTBEAT_MS;
// Last-seen times advance on every message; persist them at most this often.
const SEEN_SAVE_MS = 60 * 1000;
const OTHER_REASON = 'other';
// Machine-readable prefixes of a relay's OK message (NIP-01).
const REJECT_CODES = [
  'duplicate',
  'pow',
  'blocked',
  'rate-limited',
  'invalid',
  'restricted',
  'error',
  'auth-required',
  'mute',
];

export enum JournalKind {
  DeviceJoined = 'device-joined',
  DeviceEvicted = 'device-evicted',
  EpochRotated = 'epoch-rotated',
  SnapshotPublished = 'snapshot-published',
  SnapshotMerged = 'snapshot-merged',
  ConflictsResolved = 'conflicts-resolved',
  RelayRejected = 'relay-rejected',
  DivergenceDetected = 'divergence-detected',
  DivergenceCleared = 'divergence-cleared',
}

export enum AlertKind {
  DeviceJoined = 'device-joined',
  Divergence = 'divergence',
  NoWrites = 'no-writes',
}

export enum RelayState {
  Connecting = 'connecting',
  Open = 'open',
  Closed = 'closed',
}

export interface SnapshotCounts {
  passkeys: number;
  totp: number;
  deletions: number;
  folders: number;
}

export interface JournalEntry extends Partial<SnapshotCounts> {
  at: number;
  kind: JournalKind;
  /** Device id prefix. */
  device?: string;
  /** Relay host. */
  relay?: string;
  /** NIP-01 rejection code. */
  reason?: string;
  epoch?: number;
  conflicts?: number;
  /** Identical entries folded into this one. */
  repeat?: number;
}

/** What a session tells the monitor. Ids and counts only, never vault data. */
export type SyncNote =
  | { kind: 'device'; change: 'joined' | 'pending' | 'approved' | 'evicted'; device: string }
  | { kind: 'epoch'; epoch: number }
  | { kind: 'merged'; device: string; counts: SnapshotCounts; conflicts: number }
  | { kind: 'seen'; device: string; version: string; at: number }
  | { kind: 'digests'; local: string; heard: Record<string, string> }
  | { kind: 'settled' };

interface RelayHealth {
  url: string;
  state: RelayState;
  sent: number;
  accepted: number;
  rejected: number;
  /** Accepted over sent, 0..1; null before anything was sent. */
  ackRate: number | null;
  /** Smoothed send-to-OK time. */
  rttMs: number | null;
  lastAcceptedAt: number | null;
  lastRejection: { at: number; reason: string } | null;
}

export interface SyncAlert {
  kind: AlertKind;
  /** Full device id, for the device alerts. */
  device?: string;
  since: number;
}

interface PeerSeen {
  at: number;
  /** Protocol version of its last message. */
  v: string;
}

export interface MonitorReport {
  relays: RelayHealth[];
  peers: Record<string, PeerSeen>;
  alerts: SyncAlert[];
  journal: JournalEntry[];
}

/** Stored at SYNC_JOURNAL_KEY, protected like vault records. */
export interface MonitorRecord {
  schema: number;
  chainId: string;
  journal: JournalEntry[];
  seen: Record<string, PeerSeen>;
  diverged: Record<string, { since: number; alerted: boolean }>;
  /** Devices that joined and the user has not dismissed yet. */
  joins: Array<{ device: string; at: number }>;
}

interface MonitorHost {
  save(record: MonitorRecord): Promise<void> | void;
}

interface RelayTrack extends Omit<RelayHealth, 'ackRate'> {
  inFlight: Map<string, number>;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function isCount(value: unknown): value is number {
  return Number.isInteger(value) && (value as number) >= 0;
}

// v5 device ids are hex digests of public keys; v4 ones are UUIDs.
function isDeviceId(id: unknown): id is string {
  return typeof id === 'string' && /^[0-9a-f-]{1,64}$/i.test(id);
}

function devicePrefix(id: unknown): string | undefined {
  return isDeviceId(id) ? id.slice(0, DEVICE_PREFIX).toLowerCase() : undefined;
}

/** Host and port of a relay URL; nothing from its user info, path or query. */
function relayHost(url: unknown): string | undefined {
  if (typeof url !== 'string') {
    return undefined;
  }
  const host = url
    .replace(/^[a-z]+:\/\//i, '')
    .replace(/^[^@/?#]*@/, '')
    .split(/[/?#]/)[0];
  return /^[a-z0-9.-]+(:\d+)?$/i.test(host) ? host.toLowerCase() : undefined;
}

/** NIP-01 code of a relay's OK message, e.g. "rate-limited: slow down" gives "rate-limited". */
function rejectCode(message: unknown): string {
  const prefix = String(message ?? '')
    .split(':')[0]
    .trim()
    .toLowerCase();
  return REJECT_CODES.includes(prefix) ? prefix : OTHER_REASON;
}

/** Keep only the fields a journal entry may hold, each checked. Null when unusable. */
function cleanEntry(input: unknown): JournalEntry | null {
  if (!isObject(input) || !isCount(input.at)) {
    return null;
  }
  if (!Object.values(JournalKind).includes(input.kind as JournalKind)) {
    return null;
  }
  const entry: JournalEntry = { at: input.at, kind: input.kind as JournalKind };
  const device = devicePrefix(input.device);
  if (device) {
    entry.device = device;
  }
  const relay = relayHost(input.relay);
  if (relay) {
    entry.relay = relay;
  }
  if (input.reason !== undefined) {
    entry.reason = REJECT_CODES.includes(input.reason as string)
      ? (input.reason as string)
      : OTHER_REASON;
  }
  for (const key of [
    'epoch',
    'passkeys',
    'totp',
    'deletions',
    'folders',
    'conflicts',
    'repeat',
  ] as const) {
    if (isCount(input[key])) {
      entry[key] = input[key] as number;
    }
  }
  return entry;
}

function cleanTimes<T>(
  value: unknown,
  read: (item: Record<string, unknown>) => T | null
): Record<string, T> {
  const out: Record<string, T> = {};
  if (!isObject(value)) {
    return out;
  }
  for (const [id, item] of Object.entries(value)) {
    const parsed = isDeviceId(id) && isObject(item) ? read(item) : null;
    if (parsed) {
      out[id] = parsed;
    }
  }
  return out;
}

/** The stored record for `chainId`; null when absent, damaged or for another chain. */
function readRecord(raw: unknown, chainId: string): MonitorRecord | null {
  if (!isObject(raw) || raw.chainId !== chainId || raw.schema !== JOURNAL_SCHEMA) {
    return null;
  }
  const journal = (Array.isArray(raw.journal) ? raw.journal : [])
    .map(cleanEntry)
    .filter((entry): entry is JournalEntry => entry !== null)
    .slice(-MAX_JOURNAL_ENTRIES);
  const seen = cleanTimes(raw.seen, (item) =>
    isCount(item.at) && typeof item.v === 'string' ? { at: item.at, v: item.v.slice(0, 8) } : null
  );
  const diverged = cleanTimes(raw.diverged, (item) =>
    isCount(item.since) ? { since: item.since, alerted: item.alerted === true } : null
  );
  const joins = (Array.isArray(raw.joins) ? raw.joins : [])
    .filter((join) => isObject(join) && isDeviceId(join.device) && isCount(join.at))
    .slice(-MAX_JOINS) as MonitorRecord['joins'];
  return { schema: JOURNAL_SCHEMA, chainId, journal, seen, diverged, joins };
}

/** Counts of a vault snapshot, for the journal. */
export function snapshotCounts(contents: {
  passkeys: unknown[];
  totpEntries: unknown[];
  deletions?: unknown[];
  folders?: { folders: unknown[] };
}): SnapshotCounts {
  return {
    passkeys: contents.passkeys.length,
    totp: contents.totpEntries.length,
    deletions: contents.deletions?.length ?? 0,
    folders: contents.folders?.folders.length ?? 0,
  };
}

/** The journal as a file a user can keep or share. */
export function journalExport(journal: JournalEntry[], now = Date.now()): string {
  const entries = journal.map(cleanEntry).filter((entry) => entry !== null);
  return JSON.stringify({ kind: 'fenko-vault-sync-journal', exportedAt: now, entries }, null, 2);
}

export class SyncMonitor {
  private relays = new Map<string, RelayTrack>();
  // Oldest send that no relay has accepted since.
  private waitingSince: number | null = null;
  // Since when no relay has been open, once one was tried.
  private downSince: number | null = null;
  private savedSeen = new Map<string, number>();
  private saving: Promise<void> = Promise.resolve();

  private constructor(
    private record: MonitorRecord,
    private host: MonitorHost,
    // A first record for this chain: devices enrolled before the session
    // settles were there already, and raise no alert.
    private baseline: boolean
  ) {}

  /** Open the stored record for `chainId`, or start one. */
  static load(raw: unknown, chainId: string, host: MonitorHost): SyncMonitor {
    const record = readRecord(raw, chainId);
    const fresh: MonitorRecord = {
      schema: JOURNAL_SCHEMA,
      chainId,
      journal: [],
      seen: {},
      diverged: {},
      joins: [],
    };
    return new SyncMonitor(record ?? fresh, host, record === null);
  }

  // ── Relays (memory only) ─────────────────────────────────────────────

  private relay(url: string): RelayTrack {
    let track = this.relays.get(url);
    if (!track) {
      track = {
        url,
        state: RelayState.Connecting,
        sent: 0,
        accepted: 0,
        rejected: 0,
        rttMs: null,
        lastAcceptedAt: null,
        lastRejection: null,
        inFlight: new Map(),
      };
      this.relays.set(url, track);
    }
    return track;
  }

  relayState(url: string, state: RelayState, now = Date.now()): void {
    const track = this.relay(url);
    track.state = state;
    if (state === RelayState.Closed) {
      track.inFlight.clear();
    }

    // With no socket open, platforms hold writes back and never call relaySent.
    const anyOpen = [...this.relays.values()].some((relay) => relay.state === RelayState.Open);
    this.downSince = anyOpen ? null : (this.downSince ?? now);
  }

  relaySent(url: string, eventId: string, now = Date.now()): void {
    const track = this.relay(url);
    track.sent++;
    track.inFlight.delete(eventId);
    track.inFlight.set(eventId, now);
    if (track.inFlight.size > MAX_IN_FLIGHT) {
      track.inFlight.delete(track.inFlight.keys().next().value!);
    }
    this.waitingSince ??= now;
  }

  /** A relay's OK for one event. */
  relayAck(url: string, eventId: string, ok: boolean, message: unknown, now = Date.now()): void {
    const track = this.relay(url);
    const sentAt = track.inFlight.get(eventId);
    track.inFlight.delete(eventId);
    if (sentAt !== undefined) {
      const rtt = Math.max(0, now - sentAt);
      track.rttMs =
        track.rttMs === null ? rtt : Math.round(track.rttMs + RTT_WEIGHT * (rtt - track.rttMs));
    }
    if (ok) {
      track.accepted++;
      track.lastAcceptedAt = now;
      this.waitingSince = null;
      return;
    }
    track.rejected++;
    track.lastRejection = { at: now, reason: String(message ?? '').slice(0, MAX_REASON) };
    this.append(
      { at: now, kind: JournalKind.RelayRejected, relay: url, reason: rejectCode(message) },
      now
    );
    this.persist();
  }

  // ── Session notes ────────────────────────────────────────────────────

  note(note: SyncNote, now = Date.now()): void {
    if ('device' in note && !isDeviceId(note.device)) {
      return;
    }
    switch (note.kind) {
      case 'device':
        return this.onDevice(note.change, note.device, now);
      case 'epoch':
        this.append({ at: now, kind: JournalKind.EpochRotated, epoch: note.epoch }, now);
        return this.persist();
      case 'merged':
        return this.onMerged(note.device, note.counts, note.conflicts, now);
      case 'seen':
        return this.onSeen(note.device, note.version, note.at, now);
      case 'digests':
        return this.onDigests(note.local, note.heard, now);
      case 'settled':
        this.baseline = false;
        return;
    }
  }

  /** Relays acknowledged a snapshot of this device's vault. */
  published(counts: SnapshotCounts, now = Date.now()): void {
    this.append({ at: now, kind: JournalKind.SnapshotPublished, ...counts }, now);
    this.persist();
  }

  /** The user has seen the new-device alerts. */
  dismiss(): void {
    if (this.record.joins.length === 0) {
      return;
    }
    this.record = { ...this.record, joins: [] };
    this.persist();
  }

  private onDevice(change: string, device: string, now: number): void {
    if (change === 'joined' || change === 'pending') {
      this.append({ at: now, kind: JournalKind.DeviceJoined, device }, now);
      if (!this.baseline && !this.record.joins.some((join) => join.device === device)) {
        const joins = [...this.record.joins, { device, at: now }].slice(-MAX_JOINS);
        this.record = { ...this.record, joins };
      }
    } else if (change === 'evicted') {
      this.append({ at: now, kind: JournalKind.DeviceEvicted, device }, now);
      const diverged = { ...this.record.diverged };
      delete diverged[device];
      const joins = this.record.joins.filter((join) => join.device !== device);
      this.record = { ...this.record, diverged, joins };
    } else {
      return;
    }
    this.persist();
  }

  private onMerged(device: string, counts: SnapshotCounts, conflicts: number, now: number): void {
    this.append({ at: now, kind: JournalKind.SnapshotMerged, device, ...counts }, now);
    if (conflicts > 0) {
      this.append({ at: now, kind: JournalKind.ConflictsResolved, device, conflicts }, now);
    }
    this.persist();
  }

  private onSeen(device: string, version: string, at: number, now: number): void {
    // A clock running ahead must not make a peer look seen in the future.
    const time = Math.min(at, now);
    const previous = this.record.seen[device];
    if (previous && previous.at >= time && previous.v === version) {
      return;
    }
    const seen = { at: Math.max(time, previous?.at ?? 0), v: version.slice(0, 8) };
    this.record = { ...this.record, seen: { ...this.record.seen, [device]: seen } };

    // A peer back from offline has not had the chance to merge yet: its
    // divergence clock starts now. E.g. differs at 09:05, back at 19:00:
    // no alert before 19:30.
    const item = this.record.diverged[device];
    const returned = !previous || time - previous.at > ONLINE_GAP_MS;
    if (item && !item.alerted && returned && time > item.since) {
      const diverged = { ...this.record.diverged, [device]: { ...item, since: time } };
      this.record = { ...this.record, diverged };
    }

    const changed = this.detect(now);
    const lastSaved = this.savedSeen.get(device) ?? 0;
    if (changed || previous?.v !== version || seen.at - lastSaved >= SEEN_SAVE_MS) {
      this.savedSeen.set(device, seen.at);
      this.persist();
    }
  }

  /**
   * Compare each peer's last reported digest with this device's. A peer
   * that matches again clears its divergence, and the journal says so if it
   * had been reported.
   */
  private onDigests(local: string, heard: Record<string, string>, now: number): void {
    const diverged = { ...this.record.diverged };
    let changed = false;
    for (const id of Object.keys(diverged)) {
      if (!(id in heard)) {
        delete diverged[id];
        changed = true;
      }
    }
    for (const [id, digest] of Object.entries(heard)) {
      if (!isDeviceId(id)) {
        continue;
      }
      const current = diverged[id];
      if (digest === local) {
        if (current?.alerted) {
          this.append({ at: now, kind: JournalKind.DivergenceCleared, device: id }, now);
        }
        if (current) {
          delete diverged[id];
          changed = true;
        }
      } else if (!current) {
        diverged[id] = { since: now, alerted: false };
        changed = true;
      }
    }
    this.record = { ...this.record, diverged };
    if (this.detect(now) || changed) {
      this.persist();
    }
  }

  // A peer differs past the threshold while it is still active: report it once.
  private detect(now: number): boolean {
    let changed = false;
    const diverged = { ...this.record.diverged };
    for (const [id, item] of Object.entries(diverged)) {
      if (item.alerted || !this.divergenceDue(id, item.since, now)) {
        continue;
      }
      diverged[id] = { ...item, alerted: true };
      this.append({ at: now, kind: JournalKind.DivergenceDetected, device: id }, now);
      changed = true;
    }
    if (changed) {
      this.record = { ...this.record, diverged };
    }
    return changed;
  }

  // An offline peer is behind, not diverged: it must have been heard from
  // a full threshold after it first differed.
  private divergenceDue(id: string, since: number, now: number): boolean {
    const seen = this.record.seen[id]?.at ?? 0;
    return now - since >= DIVERGENCE_ALERT_MS && seen - since >= DIVERGENCE_ALERT_MS;
  }

  // ── Journal ──────────────────────────────────────────────────────────

  private append(input: JournalEntry, now: number): void {
    const entry = cleanEntry(input);
    if (!entry) {
      return;
    }
    const journal = [...this.record.journal];
    const last = journal[journal.length - 1];
    // A relay refusing the same thing again and again is one entry.
    if (
      last &&
      entry.kind === JournalKind.RelayRejected &&
      last.kind === entry.kind &&
      last.relay === entry.relay &&
      last.reason === entry.reason
    ) {
      journal[journal.length - 1] = { ...last, at: now, repeat: (last.repeat ?? 1) + 1 };
    } else {
      journal.push(entry);
    }
    if (journal.length > MAX_JOURNAL_ENTRIES) {
      journal.splice(0, journal.length - MAX_JOURNAL_ENTRIES);
    }
    this.record = { ...this.record, journal };
  }

  // Saves run in order. A failed save (a vault locked meanwhile) keeps the
  // record in memory; the next save writes all of it.
  private persist(): void {
    const record = this.record;
    this.saving = this.saving.then(() => this.host.save(record)).catch(() => {});
  }

  /** Resolves once every save so far has finished. */
  flush(): Promise<void> {
    return this.saving;
  }

  // ── Report ───────────────────────────────────────────────────────────

  report(now = Date.now()): MonitorReport {
    if (this.detect(now)) {
      this.persist();
    }
    const relays = [...this.relays.values()].map(({ inFlight, ...track }) => {
      void inFlight;
      return {
        ...track,
        ackRate: track.sent > 0 ? Math.min(1, track.accepted / track.sent) : null,
      };
    });

    const alerts: SyncAlert[] = this.record.joins.map((join) => ({
      kind: AlertKind.DeviceJoined,
      device: join.device,
      since: join.at,
    }));
    for (const [device, item] of Object.entries(this.record.diverged)) {
      if (item.alerted) {
        alerts.push({ kind: AlertKind.Divergence, device, since: item.since });
      }
    }
    const stalled = [this.waitingSince, this.downSince].filter((since) => since !== null);
    const since = stalled.length > 0 ? Math.min(...stalled) : null;
    if (since !== null && now - since >= WRITE_ALERT_MS) {
      alerts.push({ kind: AlertKind.NoWrites, since });
    }

    return {
      relays,
      peers: { ...this.record.seen },
      alerts,
      journal: [...this.record.journal],
    };
  }
}
