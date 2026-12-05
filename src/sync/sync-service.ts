import { ChunkCollector, Delivery, splitMessage, MAX_EVENT_BYTES } from './transport';
import { SYNC_SEND_INTERVAL_MS } from './protocol';
import { logger } from '../utils/logger';
import { type RecordOrder, type SyncDeletion } from './merge';
import { type FolderState } from './folders';
import { ChainRole } from './chains';
import {
  SyncSessionV5,
  isEventV5,
  type SessionHostV5,
  type SyncAction,
  type VaultContentsV5,
} from './sync-session';
import { RelayState, SyncMonitor, snapshotCounts, type MonitorReport } from './sync-monitor';
import {
  ChainOrigin,
  bridgePasskeys,
  canWriteOver,
  createSyncState,
  readSyncState,
  syncStateKey,
  type SyncOverview,
  type SyncStateV5,
} from './sync-state';
import {
  buildSyncMessage,
  chainFilters,
  deriveSyncKeys,
  dispatchMessage,
  openBundle,
  openMessage,
  readSyncEvent,
  sealBundle,
  sealMessage,
  signSyncEvent,
  verifySyncEvent,
  wipeFramesV4,
  type EncryptedPasskeyBundle,
  type NostrEvent,
  type SyncMessage,
  type SyncMessagePayload,
  type SyncKeys,
} from './sync-core';

export type { EncryptedPasskeyBundle, NostrEvent, SyncMessage, SyncMessagePayload };

const RECONNECT_DELAY = 5000;
const MAX_RECONNECT_DELAY = 60000;
const HEARTBEAT_INTERVAL = 300000; // 5 minutes - relays rate limit aggressively
const SYNC_DEVICES_KEY = 'sync_devices';
const MAX_DEBUG_LOGS = 200;
const MAX_PROCESSED_EVENTS = 1000; // Track last N event IDs for replay protection
// A relay that is open but has not ended its stored v5 events by then stops holding up settling.
const SETTLE_WAIT_MS = 15000;

// Fenko-operated relay first (restricted egress environments can whitelist it),
// public relays for redundancy. Events are published to ALL relays and
// subscriptions run on ALL relays — relays don't federate, so devices that
// only share one working relay still sync.
export const DEFAULT_RELAYS = [
  'wss://vaultsync.fenko.nz',
  'wss://relay.damus.io',
  'wss://nos.lol',
  'wss://relay.nostr.band',
];
const CUSTOM_RELAYS_KEY = 'custom_relays';

// Passkey data structure for sync
export interface SyncPasskey {
  id: string;
  credentialId?: string;
  type: string;
  rpId: string;
  origin?: string;
  user?: {
    id: string | null;
    name?: string;
    displayName?: string;
  };
  privateKey: string;
  publicKey: string;
  createdAt: number;
  counter: number;
  prfKey?: string;
  algorithm?: number; // COSE id; absent means ES256
  syncSource?: string;
  syncTimestamp?: number;
}

// Sync chain device info
export interface SyncDevice {
  id: string;
  name: string;
  deviceType: string;
  publicKey: string;
  createdAt: number;
  lastSeen: number;
  isThisDevice: boolean;
}

// Sync chain storage structure
export interface SyncChain {
  id: string;
  createdAt: number;
  seedHash: string;
  devices: SyncDevice[];
}

// TOTP entry synced between devices (same shape as the local store, minus
// sync metadata fields which get attached on the receiving side)
export interface SyncTotpEntry {
  id: string;
  type: 'totp' | 'hotp';
  issuer: string;
  account: string;
  secretB64: string;
  algorithm: 'SHA1' | 'SHA256' | 'SHA512';
  digits: number;
  period: number;
  counter: number;
  createdAt: number;
  lastUsed?: number;
}

export interface SyncVaultSnapshot {
  passkeys: SyncPasskey[];
  totpEntries: SyncTotpEntry[];
  deletions?: SyncDeletion[];
}

/** The background service owns vault persistence. Sync only transports records. */
export interface SyncVaultAdapter {
  getSnapshot(): Promise<SyncVaultSnapshot>;
  onPublished?(snapshot: SyncVaultSnapshot): Promise<void>;
  mergeRemote(
    passkeys: SyncPasskey[],
    totpEntries: SyncTotpEntry[],
    sourceDeviceId: string,
    deletions?: SyncDeletion[],
    order?: RecordOrder
  ): Promise<void>;
  /** Folders never travel in a v4 bundle; these are for the v5 protocol. */
  getFolders?(): Promise<FolderState>;
  mergeFolders?(remote: FolderState): Promise<void>;
  /** The local sync journal, stored like vault records. */
  loadJournal?(): Promise<unknown>;
  saveJournal?(record: object): Promise<void>;
  /** The v5 snapshot this chain carries; without it, the whole vault. */
  contents?(): Promise<VaultContentsV5>;
  /** Merge a v5 snapshot from this chain; without it, mergeRemote and mergeFolders. */
  mergeContents?(remote: VaultContentsV5, from: string, order: RecordOrder): Promise<void>;
}

// Per-relay state exposed in debug info
export interface RelayDebugState {
  url: string;
  state: 'CONNECTING' | 'OPEN' | 'CLOSING' | 'CLOSED' | 'DISCONNECTED';
}

// Debug info returned by getDebugInfo
export interface SyncDebugInfo {
  chainId: string | null;
  deviceId: string | null;
  deviceName: string | null;
  isConnected: boolean;
  relays: RelayDebugState[];
  connectedRelayCount: number;
  hasEncryptionKey: boolean;
  hasNostrKeys: boolean;
  logsCount: number;
  processedEventsCount: number;
  messageSequence: number;
}

export interface DebugLogEntry {
  timestamp: number;
  level: 'info' | 'warn' | 'error' | 'debug';
  category: string;
  message: string;
  data?: Record<string, unknown>;
}

// One WebSocket per relay, each with its own subscription and reconnect loop
interface RelayConnection {
  url: string;
  ws: WebSocket | null;
  subId: string | null;
  v5SubId?: string | null;
  /** Delivered its stored v5 events, or failed: it no longer holds up settling. */
  v5Ready?: boolean;
  reconnectTimer: ReturnType<typeof setTimeout> | null;
  reconnectDelay: number;
}

/** Signed v5 frames waiting in the send queue beside v4 messages. */
interface QueuedFrames {
  type: string;
  frames: NostrEvent[];
  onAcked?: () => Promise<void>;
}

type Outgoing = SyncMessage | QueuedFrames;

function isFrames(item: Outgoing): item is QueuedFrames {
  return 'frames' in item;
}

const NEWER_STATE_ERROR =
  'Sync settings were saved by a newer version of Fenko Vault. Update this one to use sync v5.';

// Store refuses to write over a record from a newer build.
async function saveSyncState(key: string, state: SyncStateV5): Promise<void> {
  const current = (await chrome.storage.local.get(key))[key];
  if (!canWriteOver(current)) {
    throw new Error(NEWER_STATE_ERROR);
  }
  await chrome.storage.local.set({ [key]: state });
}

export class SyncService {
  /** The default chain runs the v4 bridge and keeps the original state key; an extra chain does neither. */
  constructor(private readonly role = ChainRole.Default) {}

  private relayConnections: RelayConnection[] = [];
  private chainId: string | null = null;
  private deviceId: string | null = null;
  private deviceName: string | null = null;
  private seedHash: string | null = null;
  private encryptionKey: CryptoKey | null = null;
  private nostrPrivateKey: Uint8Array | null = null;
  private nostrPublicKey: string | null = null;
  private isConnected = false;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private firstConnectResolve: (() => void) | null = null;
  // Initializations run one at a time. Each one, and each disconnect, bumps the
  // generation so a superseded run stops at its next await.
  private initGeneration = 0;
  private initQueue: Promise<void> = Promise.resolve();
  private pendingInit: { key: string; promise: Promise<void> } | null = null;
  private debugLogs: DebugLogEntry[] = [];
  private lastBroadcastTime = 0;
  private pendingMessages = new Map<string, Outgoing>();
  private broadcastTimer: ReturnType<typeof setTimeout> | null = null;
  private sending = false;
  private deliveries = new Map<string, { msg: Outgoing; batch: Delivery<NostrEvent> }>();
  private chunks = new ChunkCollector();
  private preparing = Promise.resolve();
  private lastError = '';
  private incoming = Promise.resolve();
  private knownDevices = new Set<string>(); // Track devices we've already seen
  private processedEventIds = new Set<string>(); // SECURITY FIX: Replay protection
  private messageSequence = 0; // SECURITY FIX: Sequence numbers for ordering
  private vaultAdapter: SyncVaultAdapter | null = null;
  // Sync v5; null before initialization, or when a newer build owns the stored state.
  private session: SyncSessionV5 | null = null;
  private v5Filters = '';
  // Local relay health and sync journal; null while sync is not initialized.
  private monitor: SyncMonitor | null = null;

  private log(
    level: DebugLogEntry['level'],
    category: string,
    message: string,
    data?: Record<string, unknown>
  ): void {
    const entry: DebugLogEntry = {
      timestamp: Date.now(),
      level,
      category,
      message,
      // SECURITY FIX: Sanitize logged data to avoid exposing sensitive info
      data: this.sanitizeLogData(data),
    };
    this.debugLogs.push(entry);
    if (this.debugLogs.length > MAX_DEBUG_LOGS) {
      this.debugLogs = this.debugLogs.slice(-MAX_DEBUG_LOGS);
    }
    const prefix = `[SyncService:${category}]`;
    // Always surface errors; gate warn/info behind the debug toggle. Print the
    // sanitized copy (entry.data), never the raw data, so secrets/metadata are
    // not leaked to the console. The data goes out as text: the extension's
    // Errors page renders object arguments as "[object Object]".
    const detail = SyncService.formatLogData(entry.data);
    if (level === 'error') {
      console.error(prefix, message, detail);
    } else if (logger.isDebugEnabled()) {
      if (level === 'warn') {
        console.warn(prefix, message, detail);
      } else {
        console.log(prefix, message, detail);
      }
    }
  }

  private static formatLogData(data: Record<string, unknown> | undefined): string {
    if (!data) return '';
    try {
      return JSON.stringify(data);
    } catch {
      return String(data);
    }
  }

  // SECURITY FIX: Sanitize data before logging to avoid exposing sensitive information
  private sanitizeLogData(
    data: Record<string, unknown> | undefined
  ): Record<string, unknown> | undefined {
    if (!data) return data;
    if (typeof data !== 'object') return data;

    const sanitized = { ...data };
    const sensitiveKeys = [
      'seedHash',
      'privateKey',
      'encryptionKey',
      'nostrPrivateKey',
      'mnemonic',
      'seed',
    ];

    for (const key of sensitiveKeys) {
      if (key in sanitized) {
        sanitized[key] = '[REDACTED]';
      }
    }

    // Truncate long strings that might be keys
    for (const [key, value] of Object.entries(sanitized)) {
      if (typeof value === 'string' && value.length > 64) {
        sanitized[key] = value.substring(0, 8) + '...[truncated]';
      }
    }

    return sanitized;
  }

  getDebugLogs(): DebugLogEntry[] {
    return [...this.debugLogs];
  }

  clearDebugLogs(): void {
    this.debugLogs = [];
  }

  getDebugInfo(): SyncDebugInfo {
    // SECURITY FIX: Reduced exposure of sensitive data
    const wsStateNames: RelayDebugState['state'][] = ['CONNECTING', 'OPEN', 'CLOSING', 'CLOSED'];
    const relays: RelayDebugState[] = this.relayConnections.map((conn) => ({
      url: conn.url,
      state: conn.ws ? wsStateNames[conn.ws.readyState] : 'DISCONNECTED',
    }));
    return {
      chainId: this.chainId ? this.chainId.substring(0, 8) + '...' : null,
      deviceId: this.deviceId ? this.deviceId.substring(0, 8) + '...' : null,
      deviceName: this.deviceName,
      isConnected: this.isConnected,
      relays,
      connectedRelayCount: this.openConnections().length,
      hasEncryptionKey: !!this.encryptionKey,
      hasNostrKeys: !!this.nostrPrivateKey && !!this.nostrPublicKey,
      logsCount: this.debugLogs.length,
      processedEventsCount: this.processedEventIds.size,
      messageSequence: this.messageSequence,
    };
  }

  async initialize(
    chainId: string,
    deviceId: string,
    seedHash: string,
    deviceName?: string,
    vaultAdapter?: SyncVaultAdapter
  ): Promise<void> {
    if (vaultAdapter) this.vaultAdapter = vaultAdapter;
    // Startup, unlock and every vault change while offline can all call this
    // at once. Share the run already connecting this chain rather than opening
    // a second set of sockets.
    const key = `${chainId}:${deviceId}:${seedHash}`;
    if (this.pendingInit?.key === key) {
      this.log('info', 'init', 'Initialization already in progress for this chain');
      return this.pendingInit.promise;
    }
    if (!this.pendingInit && this.chainId === chainId && this.isConnected) {
      this.log('info', 'init', 'Already initialized for this chain');
      return;
    }

    const generation = ++this.initGeneration;
    // A superseded run may be waiting for its first relay; let it finish now.
    this.firstConnectResolve?.();
    const promise = this.initQueue.then(() =>
      this.runInitialize(generation, chainId, deviceId, seedHash, deviceName)
    );
    const entry = { key, promise };
    this.pendingInit = entry;
    this.initQueue = promise.catch(() => {});
    try {
      await promise;
    } finally {
      if (this.pendingInit === entry) this.pendingInit = null;
    }
  }

  private async runInitialize(
    generation: number,
    chainId: string,
    deviceId: string,
    seedHash: string,
    deviceName?: string
  ): Promise<void> {
    if (generation !== this.initGeneration) return;
    if (this.chainId === chainId && this.isConnected) {
      this.log('info', 'init', 'Already initialized for this chain');
      return;
    }

    // Same chain, relays still retrying in the background: reconnect them now
    // instead of replacing them, which would orphan their sockets and timers.
    if (
      this.chainId === chainId &&
      this.deviceId === deviceId &&
      this.seedHash === seedHash &&
      (this.encryptionKey || this.session) &&
      this.relayConnections.length > 0
    ) {
      this.log('info', 'init', 'Reconnecting existing relay connections');
      await this.waitForFirstRelay(() => {
        for (const conn of this.relayConnections) {
          if (conn.reconnectTimer) {
            clearTimeout(conn.reconnectTimer);
            conn.reconnectTimer = null;
          }
          this.connectRelay(conn);
        }
      });
      return;
    }

    this.closeRelayConnections();
    this.chainId = chainId;
    this.deviceId = deviceId;
    this.seedHash = seedHash;
    this.deviceName = deviceName || 'Unknown Device';

    this.log('info', 'init', 'Initializing sync service', {
      chainId: chainId.substring(0, 8) + '...',
      deviceId: deviceId.substring(0, 8) + '...',
      deviceName: this.deviceName,
    });

    this.closeSession();
    this.monitor = await this.openMonitor(chainId);
    const session = await this.openSession(chainId, seedHash);
    if (generation !== this.initGeneration) {
      session?.close();
      return;
    }
    this.session = session;

    // v4 runs only as the bridge for chains older than v5, or when this
    // build cannot run v5 on the stored state. A bridge that ended with its
    // v4 snapshots still on relays needs the keys once more to replace them.
    // Extra chains never run v4.
    const v4 = !session || session.bridging || session.needsWipe;
    if (this.role === ChainRole.Default && v4) {
      await this.deriveKeys(seedHash);
    }
    if (generation !== this.initGeneration) {
      // Disconnected (or re-initialized) while deriving. A newer run derives
      // its own keys after this one, so never leave these in memory.
      this.wipeKeys();
      return;
    }
    if (session && !session.bridging) {
      await this.stopBridge();
    }
    this.log('info', 'crypto', 'Derived encryption and signing keys');

    const relayUrls = await this.loadRelayUrls();
    if (generation !== this.initGeneration) return;
    await this.connectAll(relayUrls);

    this.log('info', 'init', 'Initialized for chain', { chainId: chainId.substring(0, 8) + '...' });
  }

  /**
   * Open v5 for this chain. A device updated from an older build migrates
   * here: its sync config stays as it is, device keys are generated once,
   * and the v4 bridge starts on. A record saved by a newer build is left
   * untouched, and this device keeps to v4 as older builds do.
   */
  private async openSession(chainId: string, seedHash: string): Promise<SyncSessionV5 | null> {
    const key = this.stateKey(chainId);
    const raw = (await chrome.storage.local.get(key))[key];
    const stored = readSyncState(raw, chainId);
    if (stored.kind === 'newer') {
      this.lastError = NEWER_STATE_ERROR;
      this.log('warn', 'v5', 'Stored sync state is from a newer build', { schema: stored.schema });
      return null;
    }

    // A missing record on an extra chain starts without the v4 bridge.
    const origin = this.role === ChainRole.Default ? ChainOrigin.Existing : ChainOrigin.Created;
    const state =
      stored.kind === 'ready' ? stored.state : await createSyncState(seedHash, chainId, origin);
    const session = await SyncSessionV5.open(
      this.sessionHost(),
      seedHash,
      state,
      this.deviceName || undefined,
      this.getDeviceType()
    );
    await session.checkBridge(await this.knownV4Devices());
    this.log('info', 'v5', 'Sync v5 ready', { bridge: session.bridging });
    return session;
  }

  // A journal that cannot be read (a vault locked meanwhile) starts afresh in memory.
  private async openMonitor(chainId: string): Promise<SyncMonitor> {
    const adapter = this.vaultAdapter;
    const raw = await Promise.resolve(adapter?.loadJournal?.()).catch(() => null);
    return SyncMonitor.load(raw, chainId, {
      save: (record) => adapter?.saveJournal?.(record),
    });
  }

  private closeSession(): void {
    this.session?.close();
    this.session = null;
    this.v5Filters = '';
  }

  private stateKey(chainId: string): string {
    return syncStateKey(this.role === ChainRole.Default ? undefined : chainId);
  }

  // Other devices this one has heard on v4, by v4 device id. None on an extra chain.
  private async knownV4Devices(): Promise<string[]> {
    if (this.role !== ChainRole.Default) {
      return [];
    }
    const chain = (await chrome.storage.local.get(SYNC_DEVICES_KEY))[SYNC_DEVICES_KEY];
    const devices: SyncDevice[] = Array.isArray(chain?.devices) ? chain.devices : [];
    return devices
      .filter((device) => device.id !== this.deviceId && !device.isThisDevice)
      .map((device) => device.id);
  }

  private sessionHost(): SessionHostV5 {
    const stateKey = this.stateKey(this.chainId!);
    return {
      snapshot: async () => {
        if (this.vaultAdapter?.contents) {
          return this.vaultAdapter.contents();
        }
        const { passkeys, totpEntries, deletions } = await this.vaultSnapshot();
        const folders = (await this.vaultAdapter?.getFolders?.()) ?? {
          folders: [],
          memberships: [],
        };
        return { passkeys, totpEntries, deletions: deletions || [], folders };
      },
      merge: async (remote, from, order) => {
        if (!this.vaultAdapter) throw new Error('Sync vault adapter is not configured');
        if (this.vaultAdapter.mergeContents) {
          return this.vaultAdapter.mergeContents(remote, from, order);
        }
        await this.vaultAdapter.mergeRemote(
          remote.passkeys as SyncPasskey[],
          remote.totpEntries as SyncTotpEntry[],
          from,
          remote.deletions,
          order
        );
        await this.vaultAdapter.mergeFolders?.(remote.folders);
      },
      save: (state) => saveSyncState(stateKey, state),
      send: (key, frames, published) => {
        const onPublished = this.vaultAdapter?.onPublished;
        const monitor = this.monitor;
        const onAcked = published
          ? async () => {
              monitor?.published(snapshotCounts(published));
              await onPublished?.({
                passkeys: published.passkeys as SyncPasskey[],
                totpEntries: published.totpEntries as SyncTotpEntry[],
                deletions: published.deletions,
              });
            }
          : undefined;
        return this.queueFrames({ type: key, frames, onAcked });
      },
      bridgeEnded: () => this.stopBridge(),
      log: (message, data) => this.log('info', 'v5', message, data),
      note: (note) => this.monitor?.note(note),
    };
  }

  /**
   * The v4 bridge ended: close v4 subscriptions, drop queued v4 messages,
   * replace this device's retained v4 snapshots, then drop the v4 keys.
   */
  private async stopBridge(): Promise<void> {
    for (const conn of this.relayConnections) {
      if (conn.subId && conn.ws?.readyState === WebSocket.OPEN) {
        try {
          conn.ws.send(JSON.stringify(['CLOSE', conn.subId]));
        } catch {
          // The socket is closing anyway
        }
      }
      conn.subId = null;
    }
    for (const [key, item] of [...this.pendingMessages]) {
      if (!isFrames(item)) {
        this.pendingMessages.delete(key);
        this.deliveries.delete(key);
      }
    }
    const keys =
      this.nostrPrivateKey && this.nostrPublicKey && this.encryptionKey
        ? {
            nostrPrivateKey: this.nostrPrivateKey,
            nostrPublicKey: this.nostrPublicKey,
            encryptionKey: this.encryptionKey,
          }
        : null;
    this.nostrPrivateKey = null;
    this.nostrPublicKey = null;
    this.encryptionKey = null;
    if (!keys) {
      return;
    }
    try {
      await this.wipeV4(keys);
    } catch (error) {
      this.log('error', 'v5', 'Could not replace v4 snapshots', { error: String(error) });
    } finally {
      keys.nostrPrivateKey.fill(0);
    }
  }

  // Retained v4 snapshots hold the vault under keys anyone with the seed derives.
  private async wipeV4(keys: SyncKeys): Promise<void> {
    const session = this.session;
    if (!session?.needsWipe) {
      return;
    }
    const { passkeys, totpEntries, deletions = [] } = await this.vaultSnapshot();
    const contents = { passkeys, totpEntries, deletions };
    const frames = await wipeFramesV4(keys, this.chainId!, this.deviceId!, contents);
    await this.queueFrames({ type: 'v4-wipe', frames, onAcked: () => session.markWiped() });
  }

  // v4 runs once v5 has settled, which decides whether the bridge stays.
  private v4Live(): boolean {
    if (!this.encryptionKey) {
      return false;
    }
    return !this.session || (this.session.settled && this.session.bridging);
  }

  /**
   * Settle v5 once every relay has delivered its stored events or failed, so
   * a roster held by a slower relay is read before the vault goes out. Then
   * start the v4 bridge, if it runs.
   */
  private async settleV5(): Promise<void> {
    const session = this.session;
    if (!session || session.settled) {
      return;
    }
    if (!this.relayConnections.every((conn) => conn.v5Ready)) {
      return;
    }
    await session.settle();
    if (!this.v4Live()) {
      return;
    }
    for (const conn of this.openConnections()) {
      this.subscribeToChain(conn);
      void this.sendToRelay(conn, this.buildAnnounceMessage());
    }
    await this.refreshSnapshot();
    await this.requestV4();
  }

  // A relay stopped holding up settling; serialized with incoming messages.
  private relayReady(conn: RelayConnection): void {
    conn.v5Ready = true;
    this.incoming = this.incoming
      .then(() => this.settleV5())
      .catch((error) => this.log('error', 'v5', String(error)));
  }

  private subscribeV5(conn: RelayConnection): void {
    if (!conn.ws || !this.session) return;
    const filters = this.session.filters();
    this.v5Filters = JSON.stringify(filters);
    // Unlike the v4 id, this one says nothing about the chain.
    conn.v5SubId = conn.v5SubId || `v5_${crypto.randomUUID().slice(0, 8)}`;
    conn.ws.send(JSON.stringify(['REQ', conn.v5SubId, ...filters]));
  }

  // Heartbeat upkeep: bridge expiry, tag rotation, retained events, digest.
  private async upkeepV5(): Promise<void> {
    const session = this.session;
    if (!session) return;
    if (session.bridging) {
      await session.checkBridge(await this.knownV4Devices());
    }
    if (JSON.stringify(session.filters()) !== this.v5Filters) {
      for (const conn of this.openConnections()) {
        this.subscribeV5(conn);
      }
    }
    await session.tick();
  }

  private async queueFrames(item: QueuedFrames): Promise<void> {
    // Serialized with v4 preparation so an older snapshot cannot land last.
    const task = this.preparing.then(() => {
      this.pendingMessages.set(item.type, item);
      this.deliveries.delete(item.type);
    });
    this.preparing = task.catch(() => {});
    await task;
    await this.flushBroadcast();
  }

  /** Relay health, peers, alerts and journal; null while sync is not initialized. */
  syncMonitor(): MonitorReport | null {
    return this.monitor?.report() ?? null;
  }

  /** Clear the new-device alerts. Returns false while sync is not initialized. */
  dismissSyncAlerts(): boolean {
    this.monitor?.dismiss();
    return this.monitor !== null;
  }

  /** Sync v5 settings for the UI; null while v5 is not running here. */
  syncOverview(
    known: string[],
    localDigest: string | null
  ): (SyncOverview & { v4RelayKey: string | null }) | null {
    if (!this.session) return null;
    return { ...this.session.overview(known, localDigest), v4RelayKey: this.nostrPublicKey };
  }

  async applySyncAction(action: SyncAction, deviceId = ''): Promise<void> {
    const session = this.session;
    if (!session) {
      throw new Error('Sync is not running. Unlock the vault and connect first.');
    }
    return session.act(action, deviceId);
  }

  private async vaultSnapshot(): Promise<{
    passkeys: SyncPasskey[];
    totpEntries: SyncTotpEntry[];
    deletions?: SyncDeletion[];
  }> {
    if (!this.vaultAdapter) throw new Error('Sync vault adapter is not configured');
    return this.vaultAdapter.getSnapshot();
  }

  private async deriveKeys(seedHash: string): Promise<void> {
    const keys = await deriveSyncKeys(seedHash, this.chainId!);
    this.encryptionKey = keys.encryptionKey;
    this.nostrPrivateKey = keys.nostrPrivateKey;
    this.nostrPublicKey = keys.nostrPublicKey;

    this.log('info', 'crypto', 'Derived Nostr keypair', {
      pubkeyPrefix: this.nostrPublicKey.substring(0, 8) + '...',
    });
  }

  // User-managed relay list from options, falling back to defaults
  private async loadRelayUrls(): Promise<string[]> {
    try {
      const result = await chrome.storage.local.get(CUSTOM_RELAYS_KEY);
      const stored = result[CUSTOM_RELAYS_KEY];
      if (Array.isArray(stored) && stored.length > 0) {
        return stored.filter((u): u is string => typeof u === 'string' && u.startsWith('wss://'));
      }
    } catch {
      // Fall through to defaults
    }
    return DEFAULT_RELAYS;
  }

  // Connect to every relay concurrently. Resolves when the FIRST relay opens
  // (sync is usable); remaining relays keep connecting/retrying in background.
  private connectAll(urls: string[]): Promise<void> {
    this.relayConnections = urls.map((url) => ({
      url,
      ws: null,
      subId: null,
      reconnectTimer: null,
      reconnectDelay: RECONNECT_DELAY,
    }));

    this.log('info', 'ws', 'Connecting to all relays', { count: urls.length, relays: urls });

    return this.waitForFirstRelay(() => {
      for (const conn of this.relayConnections) {
        this.connectRelay(conn);
      }
    });
  }

  // Run `connect`, then resolve once any relay opens or the grace period ends.
  private waitForFirstRelay(connect: () => void): Promise<void> {
    return new Promise((resolve) => {
      let settled = false;
      const settle = () => {
        if (settled) return;
        settled = true;
        this.firstConnectResolve = null;
        resolve();
      };
      this.firstConnectResolve = settle;
      // Do not hang forever when no relay is reachable (offline/firewalled).
      // The config is already persisted and the connections keep retrying in
      // the background, so resolve after a grace period and connect later.
      setTimeout(() => {
        if (!settled) {
          this.log('warn', 'ws', 'No relay connected yet; continuing in background');
          settle();
        }
      }, 12000);
      connect();
    });
  }

  private openConnections(): RelayConnection[] {
    return this.relayConnections.filter((c) => c.ws?.readyState === WebSocket.OPEN);
  }

  private connectRelay(conn: RelayConnection): void {
    if (!this.chainId) return; // Disconnected while a reconnect timer was pending

    if (
      conn.ws &&
      (conn.ws.readyState === WebSocket.OPEN || conn.ws.readyState === WebSocket.CONNECTING)
    ) {
      return;
    }

    this.log('info', 'ws', 'Connecting to relay', { relay: conn.url });

    const timeoutId = setTimeout(() => {
      this.log('warn', 'ws', 'Connection timeout after 10s', { relay: conn.url });
      conn.ws?.close();
    }, 10000);

    let ws: WebSocket;
    try {
      ws = new WebSocket(conn.url);
    } catch (error: unknown) {
      clearTimeout(timeoutId);
      const errorMessage = error instanceof Error ? error.message : String(error);
      this.log('error', 'ws', 'Failed to create WebSocket', {
        relay: conn.url,
        error: errorMessage,
      });
      this.monitor?.relayState(conn.url, RelayState.Closed);
      this.relayReady(conn);
      this.scheduleRelayReconnect(conn);
      return;
    }
    conn.ws = ws;
    this.monitor?.relayState(conn.url, RelayState.Connecting);

    ws.onopen = () => {
      clearTimeout(timeoutId);
      if (conn.ws !== ws) return; // Closed by disconnect or re-initialization
      this.log('info', 'ws', 'WebSocket connected', { relay: conn.url });
      this.monitor?.relayState(conn.url, RelayState.Open);
      conn.reconnectDelay = RECONNECT_DELAY;
      this.isConnected = true;
      if (this.v4Live()) {
        this.subscribeToChain(conn);
        void this.sendToRelay(conn, this.buildAnnounceMessage());
      }
      this.subscribeV5(conn);
      if (!conn.v5Ready) {
        setTimeout(() => {
          if (conn.ws === ws && !conn.v5Ready) {
            this.relayReady(conn);
          }
        }, SETTLE_WAIT_MS);
      }
      void this.session?.start().catch((error) => this.log('error', 'v5', String(error)));
      void this.refreshSnapshot().catch((error) => this.log('error', 'sync', String(error)));
      void this.requestSync();
      this.scheduleBroadcast();
      this.startHeartbeat();
      if (this.firstConnectResolve) {
        this.firstConnectResolve();
        this.firstConnectResolve = null;
      }
    };

    ws.onmessage = (event) => {
      this.incoming = this.incoming
        .then(() => this.handleWebSocketMessage(event.data, conn))
        .catch((error) => this.log('error', 'sync', String(error)));
    };

    ws.onclose = (event) => {
      clearTimeout(timeoutId);
      if (conn.ws !== ws) return; // A newer socket replaced this one
      conn.ws = null;
      this.monitor?.relayState(conn.url, RelayState.Closed);
      this.isConnected = this.openConnections().length > 0;
      if (!conn.v5Ready) {
        this.relayReady(conn);
      }
      this.log('warn', 'ws', 'WebSocket disconnected', {
        relay: conn.url,
        code: event.code,
        reason: event.reason,
        stillConnected: this.isConnected,
      });
      if (this.chainId) {
        this.scheduleRelayReconnect(conn);
      }
    };

    ws.onerror = () => {
      // An unreachable or flaky relay is routine: the others carry sync and
      // onclose follows with a backoff reconnect. Browsers expose no detail on
      // this event, so it is not worth a console error (which Chrome lists on
      // the extension's Errors page).
      this.log('warn', 'ws', 'Relay connection failed', { relay: conn.url });
    };
  }

  private startHeartbeat(): void {
    if (this.heartbeatTimer) return; // One global heartbeat across all relays
    this.heartbeatTimer = setInterval(() => {
      if (this.openConnections().length > 0) {
        this.log('debug', 'heartbeat', 'Sending presence announcement');
        if (this.v4Live()) {
          void this.announcePresence();
        }
        void this.upkeepV5().catch((error) => this.log('error', 'v5', String(error)));
        void this.refreshSnapshot().catch((error) => this.log('error', 'sync', String(error)));
        void this.requestSync();
      }
    }, HEARTBEAT_INTERVAL);
  }

  private stopHeartbeat(): void {
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  // Per-relay reconnect with exponential backoff (reset on successful open)
  private scheduleRelayReconnect(conn: RelayConnection): void {
    if (conn.reconnectTimer) {
      clearTimeout(conn.reconnectTimer);
    }
    const delay = conn.reconnectDelay;
    conn.reconnectDelay = Math.min(conn.reconnectDelay * 2, MAX_RECONNECT_DELAY);
    this.log('info', 'ws', 'Scheduling reconnect', { relay: conn.url, delayMs: delay });
    conn.reconnectTimer = setTimeout(() => {
      conn.reconnectTimer = null;
      this.connectRelay(conn);
    }, delay);
  }

  private subscribeToChain(conn: RelayConnection): void {
    if (!conn.ws || !this.chainId) return;

    conn.subId = `pk_${this.chainId.substring(0, 8)}_${Date.now()}`;

    // Recent chain traffic, plus one retained snapshot per device.
    const filters = chainFilters(this.chainId, this.nostrPublicKey!);
    const filter = filters[0];
    const subscribeMsg = JSON.stringify(['REQ', conn.subId, ...filters]);

    conn.ws.send(subscribeMsg);
    this.log('info', 'nostr', 'Subscribed to chain events', {
      relay: conn.url,
      subId: conn.subId,
      filter,
      chainId: this.chainId.substring(0, 8) + '...',
    });
  }

  private buildAnnounceMessage(): SyncMessage {
    return this.buildMessage('announce', { action: 'online' });
  }

  private buildMessage(type: SyncMessage['type'], payload: SyncMessagePayload): SyncMessage {
    const sender = {
      chainId: this.chainId!,
      deviceId: this.deviceId!,
      deviceName: this.deviceName || undefined,
      deviceType: this.getDeviceType(),
    };
    const msg = buildSyncMessage(sender, type, payload, ++this.messageSequence);
    // Tells bridge peers this device runs v5, so their bridge can end.
    return this.session ? { ...msg, v5: true } : msg;
  }

  private async announcePresence(): Promise<void> {
    this.log('debug', 'msg', 'Broadcasting presence announcement', {
      deviceId: this.deviceId?.substring(0, 8),
      deviceName: this.deviceName,
    });

    await this.broadcastMessage(this.buildAnnounceMessage());
  }

  // Send one message to one relay, bypassing the global broadcast rate limit.
  // Used to announce on a relay the moment its socket opens.
  private async sendToRelay(conn: RelayConnection, msg: SyncMessage): Promise<void> {
    if (!conn.ws || conn.ws.readyState !== WebSocket.OPEN) return;
    try {
      const encrypted = await this.encryptMessage(msg);
      const event = await this.createNostrEvent(encrypted);
      conn.ws.send(JSON.stringify(['EVENT', event]));
      this.monitor?.relaySent(conn.url, event.id);
      this.log('debug', 'nostr', 'Sent event to relay', {
        relay: conn.url,
        eventId: event.id?.substring(0, 8),
        msgType: msg.type,
      });
    } catch (error: unknown) {
      const errorMessage = error instanceof Error ? error.message : String(error);
      this.log('error', 'nostr', 'Failed to send to relay', {
        relay: conn.url,
        error: errorMessage,
      });
    }
  }

  private getDeviceType(): string {
    if (typeof navigator === 'undefined') return 'Desktop';
    const platform = navigator.platform?.toLowerCase() || '';
    if (platform.includes('mac')) return 'Desktop (macOS)';
    if (platform.includes('win')) return 'Desktop (Windows)';
    if (platform.includes('linux')) return 'Desktop (Linux)';
    return 'Desktop';
  }

  private async handleWebSocketMessage(data: string, conn: RelayConnection): Promise<void> {
    let receivedId: string | undefined;
    try {
      const parsed = JSON.parse(data);
      const msgType = parsed[0];

      if (msgType === 'EVENT' && parsed[2]) {
        const event = parsed[2];
        if (this.session && isEventV5(event)) {
          for (const request of await this.session.receive(event)) {
            conn.ws?.send(request);
          }
          return;
        }
        if (!this.v4Live()) {
          return; // The v4 bridge is off, or waits for v5 to settle
        }

        // SECURITY FIX: Verify Nostr event signature before processing
        const isValidSignature = await verifySyncEvent(event, this.nostrPublicKey!);
        if (!isValidSignature) {
          this.log('warn', 'nostr', 'Rejected event with invalid signature', {
            eventId: event.id?.substring(0, 8),
          });
          return;
        }

        // SECURITY FIX: Replay protection - check if we've seen this event.
        // Also dedups the same event arriving from multiple relays.
        if (this.processedEventIds.has(event.id)) {
          this.log('debug', 'nostr', 'Ignoring already processed event', {
            eventId: event.id?.substring(0, 8),
            relay: conn.url,
          });
          return;
        }

        // Reserve the ID while applying the event; release it if persistence fails.
        receivedId = event.id;
        this.processedEventIds.add(event.id);
        if (this.processedEventIds.size > MAX_PROCESSED_EVENTS) {
          // Remove oldest entries (convert to array, slice, convert back)
          const entries = Array.from(this.processedEventIds);
          this.processedEventIds = new Set(entries.slice(-MAX_PROCESSED_EVENTS / 2));
        }

        this.log('debug', 'nostr', 'Received verified EVENT', {
          eventId: event.id?.substring(0, 8),
          pubkey: event.pubkey?.substring(0, 8),
          kind: event.kind,
          relay: conn.url,
        });

        if (event?.content) {
          const read = await readSyncEvent(event, this.encryptionKey!, this.chunks, {
            chainId: this.chainId!,
            deviceId: this.deviceId!,
          });
          if (read.kind === 'partial') {
            for (const request of read.requests) {
              conn.ws?.send(request);
            }
            this.processedEventIds.delete(event.id);
            return;
          }
          if (read.kind === 'own') {
            this.log('debug', 'msg', 'Ignoring own message');
          } else if (read.kind === 'foreign') {
            this.log('debug', 'msg', 'Ignoring message from different chain');
          } else if (read.kind === 'undecryptable') {
            this.log('debug', 'crypto', 'Failed to decrypt message (wrong key or not our message)');
          } else {
            this.log('info', 'msg', 'Received sync message', {
              type: read.msg.type,
              fromDevice: read.msg.deviceId?.substring(0, 8),
              deviceName: read.msg.deviceName,
              sequence: read.msg.sequence,
            });
            await this.processSyncMessage(read.msg);
          }
        }
      } else if (msgType === 'OK') {
        const [, eventId, success, message] = parsed;
        this.monitor?.relayAck(conn.url, String(eventId), success === true, message);
        if (success) {
          for (const [type, delivery] of this.deliveries) {
            if (!delivery.batch.acknowledge(eventId) || !delivery.batch.complete) {
              continue;
            }
            this.deliveries.delete(type);
            if (this.pendingMessages.get(type) === delivery.msg) {
              this.pendingMessages.delete(type);
              if (![...this.deliveries.values()].some(({ batch }) => batch.exhausted)) {
                this.lastError = '';
              }
              if (isFrames(delivery.msg)) {
                await delivery.msg.onAcked?.();
              } else if (
                type === 'update' &&
                delivery.msg.payload.bundle &&
                this.vaultAdapter?.onPublished
              ) {
                await this.vaultAdapter.onPublished(
                  await this.decryptBundle(delivery.msg.payload.bundle)
                );
              }
            }
          }
          this.log('info', 'nostr', 'Event published successfully', {
            eventId: eventId?.substring(0, 8),
            relay: conn.url,
          });
        } else {
          this.lastError = String(message || 'Relay rejected update');
          this.log('warn', 'nostr', 'Event rejected by relay', {
            eventId: eventId?.substring(0, 8),
            relay: conn.url,
            message,
          });
        }
      } else if (msgType === 'EOSE') {
        if (String(parsed[1]).startsWith('parts_')) {
          conn.ws?.send(JSON.stringify(['CLOSE', parsed[1]]));
        }
        if (parsed[1] === conn.v5SubId) {
          conn.v5Ready = true;
          await this.settleV5();
        }
        this.log('info', 'nostr', 'End of stored events', { relay: conn.url });
      } else if (msgType === 'NOTICE') {
        this.log('info', 'nostr', 'Relay notice', { relay: conn.url, notice: parsed[1] });
      } else {
        this.log('debug', 'nostr', 'Unknown message type', {
          msgType,
          dataPreview: data.substring(0, 50),
        });
      }
    } catch (error) {
      if (receivedId) {
        this.processedEventIds.delete(receivedId);
      }
      this.log('warn', 'sync', 'Failed to process relay message');
    }
  }

  private async processSyncMessage(msg: SyncMessage): Promise<void> {
    this.log('info', 'sync', 'Processing message', {
      type: msg.type,
      from: msg.deviceId?.substring(0, 8),
      deviceName: msg.deviceName,
      sequence: msg.sequence,
    });

    await dispatchMessage(msg, {
      device: (peer) => this.updateRemoteDevice(peer),
      online: (peer) => this.handlePeerOnline(peer),
      request: (peer) => this.handleSyncRequest(peer),
      bundle: (peer) => this.handlePasskeyUpdate(peer),
    });
  }

  private async updateRemoteDevice(msg: SyncMessage): Promise<void> {
    try {
      const result = await chrome.storage.local.get(SYNC_DEVICES_KEY);
      const chain = result[SYNC_DEVICES_KEY];
      if (!chain) {
        this.log('warn', 'device', 'No chain found in storage');
        return;
      }

      const existingIndex = chain.devices.findIndex((d: SyncDevice) => d.id === msg.deviceId);

      const deviceInfo = {
        id: msg.deviceId,
        name: msg.deviceName || `Device ${msg.deviceId.substring(0, 8)}`,
        deviceType: msg.deviceType || 'Desktop',
        publicKey: '',
        createdAt: existingIndex >= 0 ? chain.devices[existingIndex].createdAt : msg.timestamp,
        lastSeen: msg.timestamp,
        isThisDevice: msg.deviceId === this.deviceId,
      };

      if (existingIndex >= 0) {
        chain.devices[existingIndex] = {
          ...chain.devices[existingIndex],
          ...deviceInfo,
          lastSeen: msg.timestamp,
        };
        this.log('debug', 'device', 'Updated existing device', {
          deviceId: msg.deviceId.substring(0, 8),
        });
      } else if (msg.deviceId !== this.deviceId) {
        chain.devices.push(deviceInfo);
        this.log('info', 'device', 'Discovered NEW device!', {
          deviceId: msg.deviceId.substring(0, 8),
          deviceName: msg.deviceName,
          deviceType: msg.deviceType,
        });
      }

      await chrome.storage.local.set({ [SYNC_DEVICES_KEY]: chain });
      this.log('debug', 'device', 'Saved device list', { deviceCount: chain.devices.length });

      if (this.session && msg.deviceId !== this.deviceId) {
        await this.session.noteV4Device(msg.deviceId, msg.v5 === true, await this.knownV4Devices());
      }
    } catch (error: unknown) {
      const errorMessage = error instanceof Error ? error.message : String(error);
      this.log('error', 'device', 'Failed to update remote device', { error: errorMessage });
    }
  }

  private async handlePeerOnline(msg: SyncMessage): Promise<void> {
    // Only share passkeys with NEW devices we haven't seen before
    if (this.knownDevices.has(msg.deviceId)) {
      this.log('debug', 'sync', 'Peer already known, skipping passkey share', {
        peer: msg.deviceId?.substring(0, 8),
      });
      return;
    }

    this.knownDevices.add(msg.deviceId);
    this.log('info', 'sync', 'New peer discovered, sharing passkeys', {
      peer: msg.deviceId?.substring(0, 8),
      peerName: msg.deviceName,
    });

    const { passkeys, totpEntries } = await this.vaultSnapshot();
    if (passkeys.length > 0 || totpEntries.length > 0) {
      await this.broadcastPasskeyUpdate(passkeys, totpEntries);
    } else {
      this.log('info', 'sync', 'No passkeys to share with peer');
    }
  }

  private async handleSyncRequest(msg: SyncMessage): Promise<void> {
    this.log('info', 'sync', 'Sync requested by peer', {
      peer: msg.deviceId?.substring(0, 8),
      requestId: msg.payload.requestId,
    });

    const { passkeys, totpEntries, deletions } = await this.vaultSnapshot();

    const bundle = await this.createEncryptedBundle(passkeys, totpEntries, deletions);

    const response = this.buildMessage('response', {
      requestId: msg.payload.requestId,
      bundle,
    });

    this.log('info', 'sync', 'Sending passkeys in response', { passkeyCount: passkeys.length });
    await this.broadcastMessage(response);
  }

  private async handlePasskeyUpdate(msg: SyncMessage): Promise<void> {
    const { bundle } = msg.payload;
    if (bundle) {
      try {
        this.log('info', 'sync', 'Received passkey bundle', {
          from: msg.deviceId?.substring(0, 8),
          passkeyCount: bundle.passkeyCount,
          totpCount: bundle.totpCount || 0,
        });
        const {
          passkeys: remotePasskeys,
          totpEntries: remoteTotp,
          deletions,
        } = await this.decryptBundle(bundle);
        if (!this.vaultAdapter) throw new Error('Sync vault adapter is not configured');
        await this.vaultAdapter.mergeRemote(remotePasskeys, remoteTotp, msg.deviceId, deletions);
      } catch (error: unknown) {
        const errorMessage = error instanceof Error ? error.message : String(error);
        this.log('error', 'sync', 'Failed to decrypt/merge bundle', { error: errorMessage });
        throw error;
      }
    }
  }

  async requestSync(): Promise<void> {
    if (!this.isConnected) {
      this.log('warn', 'sync', 'Not connected, cannot request sync');
      return;
    }
    await this.session?.request().catch((error) => this.log('error', 'v5', String(error)));
    await this.requestV4();
  }

  private async requestV4(): Promise<void> {
    if (!this.v4Live()) {
      return;
    }
    const request = this.buildMessage('request', {
      action: 'sync',
      requestId: crypto.randomUUID(),
    });

    this.log('info', 'sync', 'Requesting sync from peers', {
      requestId: request.payload.requestId,
    });
    await this.broadcastMessage(request);
  }

  async broadcastPasskeyUpdate(
    passkeys: SyncPasskey[],
    totpEntries: SyncTotpEntry[]
  ): Promise<void> {
    if (!this.isConnected || !this.chainId) {
      this.log('warn', 'sync', 'Not connected, skipping passkey broadcast');
      return;
    }
    await this.session?.share().catch((error) => this.log('error', 'v5', String(error)));
    if (!this.v4Live()) {
      return;
    }

    const snapshot = this.vaultAdapter
      ? await this.vaultSnapshot()
      : { passkeys, totpEntries, deletions: [] };
    const bundle = await this.createEncryptedBundle(
      snapshot.passkeys,
      snapshot.totpEntries,
      snapshot.deletions
    );

    const update = this.buildMessage('update', { bundle });

    await this.broadcastMessage(update);
    this.log('info', 'sync', 'Broadcasted passkey update', { passkeyCount: passkeys.length });
  }

  // Sign the event once, send the same frame to every open relay.
  // Receivers dedup by event ID, so multi-relay delivery is idempotent.
  private async refreshSnapshot(): Promise<void> {
    if (!this.vaultAdapter || !this.isConnected) {
      return;
    }
    const { passkeys, totpEntries } = await this.vaultSnapshot();
    await this.broadcastPasskeyUpdate(passkeys, totpEntries);
  }

  private async broadcastMessage(msg: SyncMessage): Promise<void> {
    // Serialize preparation so encryption cannot enqueue an older snapshot last.
    const task = this.preparing.then(async () => {
      const current = this.pendingMessages.get(msg.type);
      if (current && !isFrames(current)) {
        if (
          !msg.payload.bundle &&
          !current.payload.bundle &&
          (msg.type === 'announce' || msg.type === 'request')
        ) {
          return;
        }
        if (
          msg.payload.bundle &&
          current.payload.bundle &&
          JSON.stringify(await this.decryptBundle(msg.payload.bundle)) ===
            JSON.stringify(await this.decryptBundle(current.payload.bundle))
        ) {
          return;
        }
      }
      this.pendingMessages.set(msg.type, msg);
      this.deliveries.delete(msg.type);
    });
    this.preparing = task.catch(() => {});
    await task;
    await this.flushBroadcast();
  }

  private async flushBroadcast(): Promise<void> {
    if (this.openConnections().length === 0 || !this.chainId || this.sending) {
      return;
    }
    const eligible = [...this.pendingMessages.values()].filter((msg) => {
      const batch = this.deliveries.get(msg.type)?.batch;
      if (batch?.exhausted) {
        this.lastError = 'Sync was not acknowledged. Check relays and press Sync now to retry.';
        return false;
      }
      return !batch || batch.delay === 0;
    });
    const msg = eligible[0];
    if (!msg || Date.now() - this.lastBroadcastTime < SYNC_SEND_INTERVAL_MS) {
      this.scheduleBroadcast();
      return;
    }
    this.sending = true;
    try {
      let delivery = this.deliveries.get(msg.type);
      if (!delivery) {
        const frames = isFrames(msg) ? msg.frames : await this.v4Frames(msg);
        // A newer snapshot may have arrived during signing.
        if (this.pendingMessages.get(msg.type) !== msg) {
          return;
        }
        delivery = { msg, batch: new Delivery(frames) };
        this.deliveries.set(msg.type, delivery);
      }
      this.lastBroadcastTime = Date.now();
      for (const event of delivery.batch.take()) {
        const frame = JSON.stringify(['EVENT', event]);
        for (const conn of this.openConnections()) {
          try {
            conn.ws!.send(frame);
            this.monitor?.relaySent(conn.url, event.id);
          } catch (error) {
            this.lastError = String(error);
          }
        }
      }
    } catch (error) {
      this.lastError = String(error);
      // Encoding/size failures need an explicit retry, not a tight timer loop.
      this.pendingMessages.delete(msg.type);
      this.deliveries.delete(msg.type);
    } finally {
      this.sending = false;
      this.scheduleBroadcast();
    }
  }

  private scheduleBroadcast(): void {
    if (this.broadcastTimer || !this.chainId) {
      return;
    }
    const delays = [...this.pendingMessages.keys()].flatMap((type) => {
      const batch = this.deliveries.get(type)?.batch;
      return batch?.exhausted ? [] : [batch?.delay || 0];
    });
    if (delays.length === 0) {
      return;
    }
    this.broadcastTimer = setTimeout(
      () => {
        this.broadcastTimer = null;
        void this.flushBroadcast();
      },
      Math.max(
        0,
        SYNC_SEND_INTERVAL_MS - (Date.now() - this.lastBroadcastTime),
        Math.min(...delays)
      )
    );
  }

  private async v4Frames(msg: SyncMessage): Promise<NostrEvent[]> {
    const encrypted = await this.encryptMessage(msg);
    const frames = [];
    for (const [index, content] of splitMessage(encrypted).entries()) {
      const event = await this.createNostrEvent(content, msg.type, index);
      if (new TextEncoder().encode(JSON.stringify(['EVENT', event])).length > MAX_EVENT_BYTES) {
        throw new Error('Sync event exceeds relay message limit');
      }
      frames.push(event);
    }
    return frames;
  }

  retryPending(): void {
    this.lastError = '';
    for (const { batch } of this.deliveries.values()) {
      batch.retry();
    }
    void this.flushBroadcast();
  }

  private async createNostrEvent(
    content: string,
    type?: SyncMessage['type'],
    part = 0
  ): Promise<NostrEvent> {
    if (!this.nostrPrivateKey || !this.nostrPublicKey) {
      throw new Error('Nostr keys not initialized');
    }

    const keys = { nostrPrivateKey: this.nostrPrivateKey, nostrPublicKey: this.nostrPublicKey };
    const event = await signSyncEvent(keys, this.chainId!, this.deviceId!, content, type, part);
    this.log('debug', 'nostr', 'Created signed event', {
      id: event.id.substring(0, 8),
      pubkey: event.pubkey.substring(0, 8),
      sigLen: event.sig.length,
    });
    return event;
  }

  private async encryptMessage(msg: SyncMessage): Promise<string> {
    if (!this.encryptionKey) {
      throw new Error('Encryption key not initialized');
    }
    return sealMessage(this.encryptionKey, msg);
  }

  private async decryptMessage(encrypted: string): Promise<SyncMessage | null> {
    if (!this.encryptionKey) {
      return null;
    }
    return openMessage(this.encryptionKey, encrypted);
  }

  private async createEncryptedBundle(
    passkeys: SyncPasskey[],
    totpEntries: SyncTotpEntry[],
    deletions?: SyncDeletion[]
  ): Promise<EncryptedPasskeyBundle> {
    if (!this.encryptionKey) {
      throw new Error('Encryption key not initialized');
    }

    const tombstones =
      deletions ?? (this.vaultAdapter ? (await this.vaultSnapshot()).deletions || [] : []);
    // The bridge never carries a key type older builds cannot use.
    return sealBundle(this.encryptionKey, this.deviceId!, {
      passkeys: bridgePasskeys(passkeys),
      totpEntries,
      deletions: tombstones,
    });
  }

  private async decryptBundle(bundle: EncryptedPasskeyBundle): Promise<{
    passkeys: SyncPasskey[];
    totpEntries: SyncTotpEntry[];
    deletions?: SyncDeletion[];
  }> {
    if (!this.encryptionKey) {
      throw new Error('Encryption key not initialized');
    }
    return openBundle<SyncPasskey, SyncTotpEntry>(this.encryptionKey, bundle);
  }

  getStatus(): {
    connected: boolean;
    chainId: string | null;
    deviceId: string | null;
    lastError: string;
  } {
    return {
      connected: this.isConnected,
      lastError: this.lastError,
      chainId: this.chainId,
      deviceId: this.deviceId,
    };
  }

  async disconnect(): Promise<void> {
    this.log('info', 'ws', 'Disconnecting...');
    this.stopHeartbeat();
    if (this.broadcastTimer) {
      clearTimeout(this.broadcastTimer);
    }
    this.broadcastTimer = null;
    this.pendingMessages.clear();
    this.deliveries.clear();
    this.chunks.clear();
    this.knownDevices.clear();
    this.lastBroadcastTime = 0;
    this.closeSession();
    this.monitor = null;

    // Stop any initialization still in flight at its next await.
    this.initGeneration++;
    this.pendingInit = null;

    // chainId is cleared below, which stops onclose handlers from reconnecting,
    // but clear it before closing sockets so no handler races us
    this.chainId = null;

    this.closeRelayConnections();
    this.wipeKeys();

    this.deviceId = null;
    this.isConnected = false;
    this.processedEventIds.clear();
    this.messageSequence = 0;

    this.log('info', 'ws', 'Disconnected');
  }

  // Close every relay socket and cancel its reconnect timer. conn.ws is cleared
  // before close() so the socket's onclose does not schedule a reconnect.
  private closeRelayConnections(): void {
    for (const conn of this.relayConnections) {
      if (conn.reconnectTimer) {
        clearTimeout(conn.reconnectTimer);
        conn.reconnectTimer = null;
      }
      const ws = conn.ws;
      if (ws) {
        conn.ws = null;
        for (const subId of [conn.subId, conn.v5SubId]) {
          if (!subId || ws.readyState !== WebSocket.OPEN) continue;
          try {
            ws.send(JSON.stringify(['CLOSE', subId]));
          } catch {
            // Ignore errors when closing subscription - socket may already be closing
          }
        }
        ws.close();
      }
    }
    this.relayConnections = [];
    this.isConnected = false;
    // Release an initialization waiting for these relays to open
    this.firstConnectResolve?.();
  }

  // SECURITY FIX: Wipe sensitive keys from memory
  private wipeKeys(): void {
    if (this.nostrPrivateKey) {
      crypto.getRandomValues(this.nostrPrivateKey);
      this.nostrPrivateKey.fill(0);
      this.nostrPrivateKey = null;
    }
    this.encryptionKey = null;
    this.seedHash = null;
  }
}

export const syncService = new SyncService();
