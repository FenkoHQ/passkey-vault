/**
 * One device's sync v5 session on one chain. Platform-independent, like
 * sync-core.ts: relay sockets, the send queue, vault storage and the stored
 * state stay with each platform, which passes them in as a SessionHostV5.
 *
 *   relay EVENT ──receive──> parts reassembled ──readEventV5──┬─ enrol      roster.devices
 *                                                             ├─ roster     roster + epoch key
 *                                                             ├─ update     merge into vault
 *                                                             ├─ response   merge into vault
 *                                                             ├─ request    answer with a snapshot
 *                                                             └─ heartbeat  peer's vault digest
 *
 *   start / tick / share / request ──seal, split, sign──> host.send(key, frames)
 *
 * A session starts unsettled. Until the platform reports that every relay
 * has delivered its stored events, or failed (settle), it neither publishes
 * nor merges snapshots:
 * the roster may still turn out to be in approval mode, and the vault must
 * not go out under the chain key, or come in from an evicted device. Events
 * that cannot be read yet (unsettled, unknown author, newer epoch) are held
 * and read again once the roster moves.
 *
 * Relays do not federate, and one may open long after another. Every relay
 * opening after the first gets this device's retained events (enrolment,
 * roster, snapshot, heartbeat) again, so a peer that reaches only that relay
 * still learns of this device and reads its vault.
 */

import { hexToBytes, bytesToHex } from '@noble/hashes/utils';
import { ChunkCollector, MAX_EVENT_BYTES, splitMessage } from './transport';
import { SYNC_V5_EVENT_PREFIX } from './protocol';
import { countConflicts, vaultDigest, type RecordOrder, type SyncDeletion } from './merge';
import { snapshotCounts, type SyncNote } from './sync-monitor';
import { hlcOrder } from './hlc';
import { type FolderState } from './folders';
import type { SharePayload } from './chains';
import { verifySyncEvent, type NostrEvent } from './sync-core';
import { ES256 } from '../utils/algorithms';
import {
  ChainMode,
  RejectReason,
  applyEnrolment,
  applyRosterUpdate,
  buildBundleV5,
  buildMessageV5,
  chainTags,
  createDeviceSecrets,
  deriveChainKeysV5,
  eventAddressV5,
  loadDevice,
  needsRepublish,
  readBundleV5,
  readEventV5,
  rotateEpoch,
  sealMessageV5,
  signEventV5,
  subscriptionV5,
  tagPeriod,
  type ChainStateV5,
  type MessageTypeV5,
  type PayloadV5,
  type SyncMessageV5,
} from './sync-v5';
import {
  BridgeEnd,
  checkBridge,
  decideBridge,
  describeSync,
  endBridge,
  markWiped,
  noteV4Device,
  openSecrets,
  sealSecrets,
  type SyncOverview,
  type SyncSecretsV5,
  type SyncStateV5,
} from './sync-state';

const MAX_HELD = 64;
// Message types relays keep per device, and so must be on every relay.
const RETAINED: MessageTypeV5[] = ['enrol', 'roster', 'update', 'heartbeat'];
const MAX_AUTHORS = 32;
const MAX_SEEN = 1000;

// Events worth reading again once the roster or settlement changes.
const RETRY_REASONS = [RejectReason.Unsettled, RejectReason.UnknownDevice, RejectReason.Epoch];

type Record5 = { id: string; createdAt: number; algorithm?: unknown };

/** The vault as a v5 snapshot carries it. */
export interface VaultContentsV5 {
  passkeys: Record5[];
  totpEntries: Record5[];
  deletions: SyncDeletion[];
  folders: FolderState;
  /** Bindings and unshare marks of the chain the snapshot travels on. */
  share?: SharePayload;
}

/** Changes to v5 sync a user can make from the sync settings. */
export enum SyncAction {
  EnableApproval = 'enable-approval',
  Approve = 'approve',
  Evict = 'evict',
  EndBridge = 'end-bridge',
}

/** What a platform provides to a session. */
export interface SessionHostV5 {
  snapshot(): Promise<VaultContentsV5>;
  /** Merge a peer's vault; `order` is the v5 record order (hybrid logical clock). */
  merge(remote: VaultContentsV5, from: string, order: RecordOrder): Promise<void>;
  /** Persist the session state. Must refuse to write over a newer schema. */
  save(state: SyncStateV5): Promise<void>;
  /** Queue signed frames under `key`, replacing anything queued under it. `published` is set for vault snapshots. */
  send(key: string, frames: NostrEvent[], published?: VaultContentsV5): Promise<void>;
  /** The v4 bridge has just ended: stop publishing and reading v4, replace retained v4 snapshots. */
  bridgeEnded(): Promise<void>;
  log(message: string, data?: Record<string, unknown>): void;
  /** Sync events for the local monitor; ids and counts only. */
  note?(note: SyncNote): void;
}

/** Whether a relay event belongs to sync v5 rather than v4. */
export function isEventV5(event: NostrEvent): boolean {
  const d = event?.tags?.find((tag) => tag[0] === 'd')?.[1];
  return typeof d === 'string' && d.startsWith(`${SYNC_V5_EVENT_PREFIX}-`);
}

// A passkey whose key type the bundle lists apart keeps it, so a copy
// without the field cannot pass for ES256.
function withAlgorithms(passkeys: Record5[], algorithms: Record<string, number>): Record5[] {
  return passkeys.map((passkey) => {
    const algorithm = algorithms[passkey.id];
    if (passkey.algorithm !== undefined || algorithm === undefined || algorithm === ES256) {
      return passkey;
    }
    return { ...passkey, algorithm };
  });
}

function digestOf(contents: VaultContentsV5): string {
  return vaultDigest(contents);
}

export class SyncSessionV5 {
  private sequence = 0;
  private held: Array<{ event: NostrEvent; content: string }> = [];
  private collectors = new Map<string, ChunkCollector>();
  private seen = new Set<string>();
  private enrolled: number | null = null;
  private rosterShared: number | null = null;
  private shared: { digest: string; period: number } | null = null;
  private beat: { digest: string; period: number } | null = null;
  private saving = Promise.resolve();
  // Latest signed frames per retained type, to repeat on a relay that opens later.
  private retained = new Map<MessageTypeV5, NostrEvent[]>();
  // Whether each v5 peer's enrolment announced a running v4 bridge.
  private peerBridges = new Map<string, boolean>();

  private constructor(
    private host: SessionHostV5,
    private seedHash: string,
    private chain: ChainStateV5,
    private stored: SyncStateV5,
    private secrets: SyncSecretsV5
  ) {}

  /**
   * Open the stored state with the seed. Secrets that no longer open (a
   * damaged record) are replaced, which enrols this device afresh.
   */
  static async open(
    host: SessionHostV5,
    seedHash: string,
    stored: SyncStateV5,
    name?: string,
    type?: string
  ): Promise<SyncSessionV5> {
    let secrets: SyncSecretsV5;
    let state = stored;
    try {
      secrets = await openSecrets(seedHash, stored);
    } catch {
      host.log('Device keys could not be opened; enrolling afresh');
      secrets = { device: createDeviceSecrets(), epochKey: null };
      state = await sealSecrets(seedHash, stored, secrets);
    }

    const self = loadDevice(secrets.device, name, type);
    const roster = applyEnrolment(state.roster, self.card).roster;
    const chain: ChainStateV5 = {
      keys: await deriveChainKeysV5(seedHash, state.chainId),
      self,
      roster,
      epochKey: secrets.epochKey ? hexToBytes(secrets.epochKey) : null,
      settled: false,
    };
    const opened = { ...state, deviceId: self.card.id, roster };
    const session = new SyncSessionV5(host, seedHash, chain, opened, secrets);
    await session.persist();
    return session;
  }

  get state(): SyncStateV5 {
    return this.stored;
  }

  get bridging(): boolean {
    return this.stored.bridge.on;
  }

  /** Whether every relay's stored events have been read (see settle). */
  get settled(): boolean {
    return this.chain.settled;
  }

  /** The bridge ended, but this device's retained v4 snapshots are not yet replaced. */
  get needsWipe(): boolean {
    return !this.stored.bridge.on && !this.stored.bridge.wiped;
  }

  /** Relay filters for this period; re-send them when they change. */
  filters(now = Date.now()): Record<string, unknown>[] {
    return subscriptionV5(chainTags(this.chain.keys.tagKey, now).subscribe);
  }

  /** Forget key material. The session is unusable afterwards. */
  close(): void {
    this.chain.self.nostrPrivateKey.fill(0);
    this.chain.self.dsaSecret.fill(0);
    this.chain.self.kemSecret.fill(0);
    this.chain.epochKey?.fill(0);
    this.collectors.clear();
    this.held = [];
  }

  // ── Outgoing ──────────────────────────────────────────────────────────

  /**
   * On each relay connect: announce this device, and the roster in approval
   * mode. A relay opening after that gets the retained events again.
   */
  async start(now = Date.now()): Promise<void> {
    const first = this.enrolled === null;
    if (first) {
      await this.enrol(now);
    }
    if (this.rosterShared === null) {
      await this.shareRoster(now);
    }
    if (!first) {
      await this.republish();
    }
  }

  private async republish(): Promise<void> {
    for (const [type, frames] of this.retained) {
      await this.host.send(`v5-${type}`, frames);
    }
  }

  /** Periodic upkeep: republish retained events after a tag rotation, heartbeat. */
  async tick(now = Date.now()): Promise<void> {
    if (needsRepublish(this.enrolled, now)) {
      await this.enrol(now);
    }
    if (needsRepublish(this.rosterShared, now)) {
      await this.shareRoster(now);
    }
    await this.share('update', false, now);
    await this.heartbeat(now);
  }

  /** Publish this device's vault, unless the same one is already out this period. */
  async share(type: 'update' | 'response' = 'update', force = false, now = Date.now()) {
    if (!this.canShare()) {
      return;
    }
    const contents = await this.host.snapshot();
    const digest = digestOf(contents);
    const fresh = this.shared?.digest !== digest || needsRepublish(this.shared.period, now);
    if (type === 'update' && !force && !fresh) {
      return;
    }

    const bundle = buildBundleV5<Record5, Record5>(contents);
    await this.publish(type, { bundle }, now, contents);
    if (type === 'update') {
      this.shared = { digest, period: tagPeriod(now) };
    }
  }

  async request(now = Date.now()): Promise<void> {
    if (!this.chain.settled) {
      return;
    }
    await this.publish('request', { action: 'sync', requestId: crypto.randomUUID() }, now);
  }

  private canShare(): boolean {
    if (!this.chain.settled) {
      return false;
    }
    return this.chain.roster.mode === ChainMode.Open || this.chain.epochKey !== null;
  }

  private async enrol(now: number): Promise<void> {
    // A joiner reads this to decide whether the chain still needs v4.
    const { bridge } = this.stored;
    const payload = { card: this.chain.self.card, bridge: bridge.on && !bridge.pending };
    await this.publish('enrol', payload, now);
    this.enrolled = tagPeriod(now);
  }

  private async shareRoster(now: number): Promise<void> {
    const { roster } = this.chain;
    if (roster.mode !== ChainMode.Approval || Object.keys(this.stored.wraps).length === 0) {
      return;
    }
    await this.publish(
      'roster',
      { roster: { history: roster.history, wraps: this.stored.wraps } },
      now
    );
    this.rosterShared = tagPeriod(now);
  }

  private async heartbeat(now: number): Promise<void> {
    if (!this.chain.settled) {
      return;
    }
    const digest = digestOf(await this.host.snapshot());
    this.noteDigests(digest);
    if (this.beat?.digest === digest && !needsRepublish(this.beat.period, now)) {
      return;
    }
    await this.publish('heartbeat', { digest }, now);
    this.beat = { digest, period: tagPeriod(now) };
  }

  private async publish(
    type: MessageTypeV5,
    payload: PayloadV5,
    now: number,
    published?: VaultContentsV5
  ): Promise<void> {
    const msg = buildMessageV5(this.chain, type, payload, ++this.sequence, now);
    const { publish: tag } = chainTags(this.chain.keys.tagKey, now);
    const address = eventAddressV5(tag, type);
    const content = await sealMessageV5(this.chain, msg, address);

    const frames: NostrEvent[] = [];
    for (const [part, piece] of splitMessage(content).entries()) {
      const event = await signEventV5(this.chain, address, tag, piece, part);
      if (new TextEncoder().encode(JSON.stringify(['EVENT', event])).length > MAX_EVENT_BYTES) {
        throw new Error('Sync event exceeds relay message limit');
      }
      frames.push(event);
    }
    if (RETAINED.includes(type)) {
      this.retained.set(type, frames);
    }
    await this.host.send(`v5-${type}`, frames, published);
  }

  // ── Incoming ──────────────────────────────────────────────────────────

  /**
   * Read one relay event. Returns relay requests for the missing parts of a
   * split message, for the platform to send to the relay it came from.
   */
  async receive(event: NostrEvent): Promise<string[]> {
    if (!event?.id || this.seen.has(event.id)) {
      return [];
    }
    // Every part is checked against its own author before it is kept.
    if (!(await verifySyncEvent(event, event.pubkey))) {
      return [];
    }

    const collector = this.collector(event.pubkey);
    let content: string | null;
    try {
      content = collector.accept(event.content);
    } catch {
      return [];
    }
    if (content === null) {
      const address = event.tags.find((tag) => tag[0] === 'd')?.[1] || '';
      return collector.missing(event.content, address, event.pubkey);
    }

    await this.process(event, content);
    this.remember(event.id);
    return [];
  }

  /** The relays have delivered their stored events; snapshots may flow. */
  async settle(now = Date.now()): Promise<void> {
    if (this.chain.settled) {
      return;
    }
    this.chain.settled = true;
    this.host.note?.({ kind: 'settled' });
    await this.replay();
    await this.decideBridge(now);
    await this.share('update', true, now);
    await this.request(now);
  }

  // One collector per author, so one author cannot evict another's parts.
  private collector(author: string): ChunkCollector {
    let collector = this.collectors.get(author);
    if (!collector) {
      if (this.collectors.size >= MAX_AUTHORS) {
        this.collectors.delete(this.collectors.keys().next().value!);
      }
      collector = new ChunkCollector();
      this.collectors.set(author, collector);
    }
    return collector;
  }

  private remember(id: string): void {
    this.seen.add(id);
    if (this.seen.size > MAX_SEEN) {
      this.seen.delete(this.seen.values().next().value!);
    }
  }

  private hold(event: NostrEvent, content: string): void {
    this.held = this.held.filter((item) => item.event.id !== event.id);
    this.held.push({ event, content });
    if (this.held.length > MAX_HELD) {
      this.held.shift();
    }
  }

  private async replay(): Promise<void> {
    const held = this.held;
    this.held = [];
    for (const { event, content } of held) {
      await this.process(event, content);
    }
  }

  private async process(event: NostrEvent, content: string): Promise<void> {
    const read = await readEventV5(this.chain, event, content);
    if (read.kind === 'own') {
      return;
    }
    if (read.kind === 'rejected') {
      if (RETRY_REASONS.includes(read.reason)) {
        this.hold(event, content);
      }
      this.host.log('Set aside a v5 event', { reason: read.reason });
      return;
    }

    const { msg } = read;
    this.host.note?.({ kind: 'seen', device: msg.deviceId, version: msg.v, at: msg.timestamp });
    switch (msg.type) {
      case 'enrol':
        return this.onEnrol(msg);
      case 'roster':
        return this.onRoster(msg);
      case 'update':
      case 'response':
        return this.onSnapshot(msg);
      case 'request':
        return this.onRequest(msg);
      case 'heartbeat':
        return this.onHeartbeat(msg);
    }
  }

  private async onEnrol(msg: SyncMessageV5): Promise<void> {
    const card = msg.payload.card;
    if (typeof msg.payload.bridge === 'boolean') {
      this.peerBridges.set(msg.deviceId, msg.payload.bridge);
    }
    const before = this.chain.roster.devices[card.id];
    const { roster, event } = applyEnrolment(this.chain.roster, card);
    if (JSON.stringify(before) === JSON.stringify(roster.devices[card.id])) {
      return;
    }
    this.chain.roster = roster;
    this.stored = { ...this.stored, roster };
    await this.persist();
    if (event) {
      this.host.log(`Device ${event.kind}`, { device: card.id.slice(0, 8), name: card.name });
      this.host.note?.({ kind: 'device', change: event.kind, device: card.id });
      await this.replay();
    }
  }

  private async onRoster(msg: SyncMessageV5): Promise<void> {
    const update = msg.payload.roster;
    const result = await applyRosterUpdate(this.chain, update);
    if (result.kind === 'rejected') {
      this.host.log('Refused a roster change', { reason: result.reason });
      return;
    }
    if (result.roster === this.chain.roster) {
      return;
    }
    for (const event of result.events) {
      this.host.log(`Device ${event.kind}`, { device: event.device.id.slice(0, 8) });
      this.host.note?.({ kind: 'device', change: event.kind, device: event.device.id });
    }
    await this.adoptRoster(result.roster, result.epochKey, update.wraps);
    await this.replay();
    await this.share('update', true);
  }

  private async onSnapshot(msg: SyncMessageV5): Promise<void> {
    let remote: VaultContentsV5;
    let algorithms: Record<string, number>;
    try {
      const bundle = readBundleV5<Record5, Record5>(msg.payload.bundle);
      algorithms = bundle.algorithms;
      remote = {
        passkeys: bundle.passkeys,
        totpEntries: bundle.totpEntries,
        deletions: bundle.deletions,
        folders: bundle.folders,
        share: bundle.share,
      };
    } catch (error) {
      this.host.log('Refused a v5 snapshot', { error: String(error) });
      return;
    }

    // What the peer holds, before this device adds anything to its copy.
    const remoteDigest = digestOf(remote);
    await this.hear(msg.deviceId, remoteDigest);
    const local = this.host.note ? await this.host.snapshot() : null;
    const passkeys = withAlgorithms(remote.passkeys, algorithms);
    await this.host.merge({ ...remote, passkeys }, msg.deviceId, hlcOrder());
    if (local && digestOf(local) !== remoteDigest) {
      const conflicts =
        countConflicts(local.passkeys, remote.passkeys) +
        countConflicts(local.totpEntries, remote.totpEntries);
      const counts = snapshotCounts(remote);
      this.host.note?.({ kind: 'merged', device: msg.deviceId, counts, conflicts });
    }
  }

  private async onRequest(msg: SyncMessageV5): Promise<void> {
    if (!this.canShare()) {
      return;
    }
    // A peer known to hold this vault already needs no answer.
    const local = digestOf(await this.host.snapshot());
    if (this.stored.heard[msg.deviceId] === local) {
      return;
    }
    await this.share('response', true);
  }

  private async onHeartbeat(msg: SyncMessageV5): Promise<void> {
    const digest = msg.payload.digest;
    if (typeof digest === 'string') {
      await this.hear(msg.deviceId, digest);
    }
  }

  private async hear(deviceId: string, digest: string): Promise<void> {
    if (this.stored.heard[deviceId] === digest) {
      return;
    }
    this.stored = { ...this.stored, heard: { ...this.stored.heard, [deviceId]: digest } };
    await this.persist();
    if (this.host.note) {
      this.noteDigests(digestOf(await this.host.snapshot()));
    }
  }

  // Digests of peers that may still sync with this device, for the monitor.
  private noteDigests(local: string): void {
    const { roster } = this.chain;
    const open = roster.mode === ChainMode.Open;
    const heard = Object.fromEntries(
      Object.entries(this.stored.heard).filter(
        ([id]) => roster.devices[id] && (open || roster.approved.includes(id))
      )
    );
    this.host.note?.({ kind: 'digests', local, heard });
  }

  // ── Changes made here ────────────────────────────────────────────────

  async act(action: SyncAction, deviceId = ''): Promise<void> {
    switch (action) {
      case SyncAction.EnableApproval:
        return this.enableApproval();
      case SyncAction.Approve:
        return this.approve(deviceId);
      case SyncAction.Evict:
        return this.evict(deviceId);
      case SyncAction.EndBridge:
        return this.endBridge();
    }
  }

  /**
   * Turn approval mode on. Every device enrolled now stays approved; any
   * later one waits for approval. There is no way back to open mode, and the
   * v4 bridge ends here: v4 carries the vault under the seed alone.
   */
  async enableApproval(): Promise<void> {
    if (this.chain.roster.mode === ChainMode.Approval) {
      return;
    }
    await this.rotate(Object.keys(this.chain.roster.devices));
  }

  async approve(deviceId: string): Promise<void> {
    this.requireApproval();
    await this.rotate([...this.chain.roster.approved, deviceId]);
  }

  /** Evict a device: a new epoch key goes to every approved device but it. */
  async evict(deviceId: string): Promise<void> {
    this.requireApproval();
    if (deviceId === this.chain.self.card.id) {
      throw new Error('This device cannot evict itself');
    }
    await this.rotate(this.chain.roster.approved.filter((id) => id !== deviceId));
    this.host.note?.({ kind: 'device', change: 'evicted', device: deviceId });
  }

  private requireApproval(): void {
    if (this.chain.roster.mode !== ChainMode.Approval) {
      throw new Error('Turn on device approval first');
    }
  }

  private async rotate(members: string[], now = Date.now()): Promise<void> {
    const { update, roster, epochKey } = await rotateEpoch(this.chain, members, now);
    await this.adoptRoster(roster, epochKey, update.wraps);
    this.rosterShared = null;
    await this.shareRoster(now);
    await this.share('update', true, now);
  }

  private async adoptRoster(
    roster: ChainStateV5['roster'],
    epochKey: Uint8Array | null,
    wraps: SyncStateV5['wraps']
  ): Promise<void> {
    if (roster.epoch !== this.chain.roster.epoch) {
      this.host.note?.({ kind: 'epoch', epoch: roster.epoch });
    }
    this.chain.roster = roster;
    this.chain.epochKey = epochKey;
    this.secrets = { ...this.secrets, epochKey: epochKey ? bytesToHex(epochKey) : null };
    const { sealed } = await sealSecrets(this.seedHash, this.stored, this.secrets);
    this.stored = { ...this.stored, roster, wraps, sealed };
    if (roster.mode === ChainMode.Approval) {
      await this.updateBridge(endBridge(this.stored, BridgeEnd.Approval));
    }
    await this.persist();
  }

  // ── v4 bridge ────────────────────────────────────────────────────────

  /** Apply the bridge's end conditions; `known` lists the other v4 device ids. */
  async checkBridge(known: string[], now = Date.now()): Promise<boolean> {
    if (await this.updateBridge(checkBridge(this.stored, known, now))) {
      await this.persist();
    }
    return this.bridging;
  }

  /** A v4 message arrived from `deviceId`, announcing v5 or not. */
  async noteV4Device(deviceId: string, v5: boolean, known: string[]): Promise<boolean> {
    const next = noteV4Device(this.stored, deviceId, v5);
    if (next !== this.stored) {
      this.stored = next;
      await this.persist();
    }
    return this.checkBridge(known);
  }

  async endBridge(): Promise<void> {
    if (await this.updateBridge(endBridge(this.stored, BridgeEnd.User))) {
      await this.persist();
    }
  }

  /** The platform's replacement of retained v4 snapshots was acknowledged. */
  async markWiped(): Promise<void> {
    this.stored = markWiped(this.stored);
    await this.persist();
  }

  // A joiner's pending bridge, once the relays' enrolments are read.
  private async decideBridge(now: number): Promise<void> {
    if (!this.stored.bridge.pending) {
      return;
    }
    const peers = [...this.peerBridges]
      .filter(([id]) => id !== this.chain.self.card.id)
      .map(([, bridging]) => bridging);
    const next = decideBridge(this.stored, peers, now);
    this.host.log('v4 bridge decided', { on: next.bridge.on, peers: peers.length });
    if (!(await this.updateBridge(next))) {
      return;
    }
    await this.persist();
    // Announce the running bridge, so later joiners keep it too.
    if (next.bridge.on && this.enrolled !== null) {
      await this.enrol(now);
    }
  }

  // Returns whether the state changed; tells the platform when the bridge ends.
  private async updateBridge(next: SyncStateV5): Promise<boolean> {
    if (next === this.stored) {
      return false;
    }
    const ended = this.stored.bridge.on && !next.bridge.on;
    this.stored = next;
    if (ended) {
      this.host.log('v4 bridge ended', { reason: next.bridge.reason });
      await this.host.bridgeEnded();
      // Joiners read the bridge flag from the enrolment.
      if (this.enrolled !== null) {
        await this.enrol(Date.now());
      }
    }
    return true;
  }

  overview(known: string[], localDigest: string | null): SyncOverview {
    return describeSync(this.stored, known, localDigest);
  }

  private persist(): Promise<void> {
    const write = this.saving.then(() => this.host.save(this.stored));
    this.saving = write.catch(() => {});
    return write;
  }
}
