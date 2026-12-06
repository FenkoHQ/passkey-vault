/**
 * What a device keeps about sync v5 between runs, one record per device:
 *
 *   sync_v5 {
 *     schema    store layout version; a build never writes over a newer one
 *     chainId   the chain this record belongs to
 *     deviceId  this device's v5 id (public: it is derived from public keys)
 *     since     when this device first ran v5 on the chain
 *     bridge    whether v4 still runs beside v5, and why it stopped
 *     roster    v5 devices, approval mode, roster history
 *     wraps     epoch key wraps of the latest roster change, to republish it
 *     heard     last vault digest each v5 peer reported
 *     upgraded  v4 device ids that announced v5 over the bridge
 *     sealed    device secrets and epoch key, AES-GCM under a key from the seed
 *   }
 *
 * The secrets are sealed with a key derived from the seed hash, so they are
 * exactly as protected as the seed: readable wherever the seed is, and only
 * there. A PIN'd vault keeps the seed encrypted, so the secrets open only
 * while it is unlocked, which is when sync runs. Nothing else here is secret.
 *
 * v4 bridge, for chains that existed before v5:
 *
 *   on ──every known v4 device announced v5──> off (upgraded)
 *      ──90 days after `since`──────────────> off (expired)
 *      ──the user turns it off──────────────> off (user)
 *      ──device approval turned on──────────> off (approval)
 *
 * A chain created on this build starts with the bridge off. A device that
 * joins cannot tell an old chain from a new one, so its bridge starts
 * pending: it sends and reads no v4 until it has read the relays' v5
 * enrolments, then keeps the bridge only if a v5 peer still bridges or no
 * v5 peer exists (a chain whose devices all predate v5):
 *
 *   pending ──some peer bridges, or none heard──> on
 *           ──every v5 peer announced no bridge──> off (upgraded)
 *
 * The v4 snapshots a device left on relays are sealed with keys anyone with
 * the seed can derive. When its bridge ends the device replaces them, and
 * records `wiped` once relays acknowledge it.
 */

import { sha256 } from '@noble/hashes/sha256';
import { hkdf } from '@noble/hashes/hkdf';
import { base64ToUint8Array, uint8ArrayToBase64 } from '../utils/base64';
import { ES256, passkeyAlgorithm } from '../utils/algorithms';
import { SYNC_V5_KEY_PREFIX } from './protocol';
import {
  ChainMode,
  PeerSync,
  createDeviceSecrets,
  createRoster,
  loadDevice,
  peerSyncStates,
  type DeviceSecrets,
  type RosterUpdate,
  type RosterV5,
} from './sync-v5';

export const SYNC_STATE_KEY = 'sync_v5';
export const SYNC_STATE_SCHEMA = 1;
export const BRIDGE_DAYS = 90;

const DAY_MS = 24 * 3600 * 1000;
const BRIDGE_MS = BRIDGE_DAYS * DAY_MS;
const KEY_BYTES = 32;
const NONCE_BYTES = 12;

/** How this device came to the chain; decides whether the v4 bridge starts on. */
export enum ChainOrigin {
  Created = 'created',
  Joined = 'joined',
  Existing = 'existing',
}

export enum BridgeEnd {
  Upgraded = 'upgraded',
  Expired = 'expired',
  User = 'user',
  /** Approval mode is on: v4 would hand the vault to anyone with the seed. */
  Approval = 'approval',
  NewChain = 'new-chain',
}

export interface BridgeState {
  on: boolean;
  reason?: BridgeEnd;
  endedAt?: number;
  /** Joined, and not yet known whether the chain predates v5. Publishes no v4. */
  pending?: boolean;
  /** The bridge is off and this device's retained v4 snapshots are replaced. */
  wiped?: boolean;
}

export interface SyncStateV5 {
  schema: number;
  chainId: string;
  deviceId: string;
  since: number;
  bridge: BridgeState;
  roster: RosterV5;
  wraps: RosterUpdate['wraps'];
  heard: Record<string, string>;
  upgraded: string[];
  sealed: { n: string; c: string };
}

/** Secrets kept sealed inside SyncStateV5. Hex. */
export interface SyncSecretsV5 {
  device: DeviceSecrets;
  epochKey: string | null;
}

export type StoredState =
  | { kind: 'ready'; state: SyncStateV5 }
  | { kind: 'missing' }
  | { kind: 'newer'; schema: number };

/** Sync settings as the UI shows them, from the stored state alone. */
export interface SyncOverview {
  mode: ChainMode;
  bridge: BridgeState & { endsAt: number; waiting: number };
  devices: Array<{
    id: string;
    name: string;
    type: string;
    nostr: string;
    self: boolean;
    approved: boolean;
    sync: PeerSync | null;
  }>;
  /**
   * The relays were read and no other device is on a chain this device did
   * not create. A mistyped recovery phrase lands here: it decodes to another
   * seed, so to another, empty chain.
   */
  alone: boolean;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function isRoster(value: unknown): value is RosterV5 {
  if (!isObject(value) || !isObject(value.devices)) {
    return false;
  }
  if (!Array.isArray(value.approved) || !Array.isArray(value.history)) {
    return false;
  }
  return Object.values(ChainMode).includes(value.mode as ChainMode);
}

/**
 * The stored record for `chainId`. A record for another chain reads as
 * missing; one from a newer build reads as 'newer' and must not be written.
 */
export function readSyncState(value: unknown, chainId: string): StoredState {
  if (!isObject(value) || !Number.isInteger(value.schema)) {
    return { kind: 'missing' };
  }
  if ((value.schema as number) > SYNC_STATE_SCHEMA) {
    return { kind: 'newer', schema: value.schema as number };
  }
  if (value.chainId !== chainId || typeof value.deviceId !== 'string') {
    return { kind: 'missing' };
  }
  if (!isRoster(value.roster) || !isObject(value.sealed)) {
    return { kind: 'missing' };
  }

  const state = value as unknown as SyncStateV5;
  return {
    kind: 'ready',
    state: {
      ...state,
      bridge: isObject(state.bridge) ? state.bridge : { on: false },
      wraps: isObject(state.wraps) ? state.wraps : {},
      heard: isObject(state.heard) ? state.heard : {},
      upgraded: Array.isArray(state.upgraded) ? state.upgraded : [],
    },
  };
}

/** Storage key of a chain's state: the default chain keeps SYNC_STATE_KEY, as before. */
export function syncStateKey(extraChainId?: string): string {
  return extraChainId ? `${SYNC_STATE_KEY}:${extraChainId}` : SYNC_STATE_KEY;
}

/** Whether this build may write over what storage holds now. */
export function canWriteOver(current: unknown): boolean {
  return !isObject(current) || !((current.schema as number) > SYNC_STATE_SCHEMA);
}

async function secretsKey(seedHash: string, chainId: string): Promise<CryptoKey> {
  const raw = hkdf(
    sha256,
    new TextEncoder().encode(seedHash),
    undefined,
    `${SYNC_V5_KEY_PREFIX}-device-secrets-${chainId}`,
    KEY_BYTES
  );
  return crypto.subtle.importKey('raw', new Uint8Array(raw), 'AES-GCM', false, [
    'encrypt',
    'decrypt',
  ]);
}

async function seal(
  seedHash: string,
  chainId: string,
  secrets: SyncSecretsV5
): Promise<SyncStateV5['sealed']> {
  const nonce = crypto.getRandomValues(new Uint8Array(NONCE_BYTES));
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: new TextEncoder().encode(chainId) },
    await secretsKey(seedHash, chainId),
    new TextEncoder().encode(JSON.stringify(secrets))
  );
  return { n: uint8ArrayToBase64(nonce), c: uint8ArrayToBase64(new Uint8Array(ciphertext)) };
}

/** Throws when the seed does not open them. */
export async function openSecrets(seedHash: string, state: SyncStateV5): Promise<SyncSecretsV5> {
  const plaintext = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: new Uint8Array(base64ToUint8Array(state.sealed.n)),
      additionalData: new TextEncoder().encode(state.chainId),
    },
    await secretsKey(seedHash, state.chainId),
    new Uint8Array(base64ToUint8Array(state.sealed.c))
  );
  const secrets = JSON.parse(new TextDecoder().decode(plaintext)) as SyncSecretsV5;
  loadDevice(secrets.device);
  return secrets;
}

export async function sealSecrets(
  seedHash: string,
  state: SyncStateV5,
  secrets: SyncSecretsV5
): Promise<SyncStateV5> {
  return { ...state, sealed: await seal(seedHash, state.chainId, secrets) };
}

/**
 * A first record for this device: fresh device keys, generated once. A chain
 * created here is v5 only; one already in use keeps the v4 bridge, since
 * other devices on it may not run v5 yet; one joined decides on settling.
 */
export async function createSyncState(
  seedHash: string,
  chainId: string,
  origin: ChainOrigin,
  now = Date.now()
): Promise<SyncStateV5> {
  const bridges: Record<ChainOrigin, BridgeState> = {
    [ChainOrigin.Created]: { on: false, reason: BridgeEnd.NewChain, endedAt: now, wiped: true },
    [ChainOrigin.Joined]: { on: true, pending: true },
    [ChainOrigin.Existing]: { on: true },
  };
  const bridge = bridges[origin];
  const secrets: SyncSecretsV5 = { device: createDeviceSecrets(), epochKey: null };
  return {
    schema: SYNC_STATE_SCHEMA,
    chainId,
    deviceId: loadDevice(secrets.device).card.id,
    since: now,
    bridge,
    roster: createRoster(),
    wraps: {},
    heard: {},
    upgraded: [],
    sealed: await seal(seedHash, chainId, secrets),
  };
}

export function endBridge(state: SyncStateV5, reason: BridgeEnd, now = Date.now()): SyncStateV5 {
  if (!state.bridge.on) {
    return state;
  }
  // A pending bridge never published, so there is nothing to wipe.
  const wiped = state.bridge.pending ? { wiped: true } : {};
  return { ...state, bridge: { on: false, reason, endedAt: now, ...wiped } };
}

/**
 * Settle a joiner's pending bridge. `peers` holds, per v5 peer heard, whether
 * it announced a running bridge.
 */
export function decideBridge(state: SyncStateV5, peers: boolean[], now = Date.now()): SyncStateV5 {
  if (!state.bridge.pending) {
    return state;
  }
  if (peers.length > 0 && peers.every((bridging) => !bridging)) {
    return endBridge(state, BridgeEnd.Upgraded, now);
  }
  return { ...state, bridge: { on: true } };
}

export function markWiped(state: SyncStateV5): SyncStateV5 {
  return { ...state, bridge: { ...state.bridge, wiped: true } };
}

/**
 * Turn the bridge off once its time is up, or once every v4 device this
 * device knows of (`known`, other than itself) announced v5. With no other
 * device known only the timer applies: an old device may simply be offline.
 */
export function checkBridge(state: SyncStateV5, known: string[], now = Date.now()): SyncStateV5 {
  if (!state.bridge.on) {
    return state;
  }
  if (now - state.since >= BRIDGE_MS) {
    return endBridge(state, BridgeEnd.Expired, now);
  }
  if (known.length > 0 && known.every((id) => state.upgraded.includes(id))) {
    return endBridge(state, BridgeEnd.Upgraded, now);
  }
  return state;
}

/** Record that a v4 device announced (or no longer announces) v5. */
export function noteV4Device(state: SyncStateV5, deviceId: string, v5: boolean): SyncStateV5 {
  const listed = state.upgraded.includes(deviceId);
  if (listed === v5) {
    return state;
  }
  const upgraded = v5
    ? [...state.upgraded, deviceId]
    : state.upgraded.filter((id) => id !== deviceId);
  return { ...state, upgraded };
}

/** Only ES256 passkeys travel over the v4 bridge; older builds can use no other. */
export function bridgePasskeys<P extends { algorithm?: unknown }>(passkeys: P[]): P[] {
  return passkeys.filter((passkey) => passkeyAlgorithm(passkey) === ES256);
}

/** Sync settings for the UI. `localDigest` null leaves every peer's state unknown. */
export function describeSync(
  state: SyncStateV5,
  known: string[],
  localDigest: string | null
): SyncOverview {
  const { roster } = state;
  const selfId = state.deviceId;
  const states = localDigest ? peerSyncStates(localDigest, state.heard) : {};
  const devices = Object.values(roster.devices).map((card) => ({
    id: card.id,
    name: card.name || card.id.slice(0, 8),
    type: card.type || '',
    nostr: card.nostr,
    self: card.id === selfId,
    approved: roster.mode === ChainMode.Open || roster.approved.includes(card.id),
    sync: card.id === selfId ? null : (states[card.id] ?? null),
  }));

  // A joined chain stays pending until the relays' enrolments are read.
  const settled = !state.bridge.pending;
  const createdHere = state.bridge.reason === BridgeEnd.NewChain;
  const hasPeer = known.length > 0 || devices.some((device) => !device.self);

  return {
    mode: roster.mode,
    bridge: {
      ...state.bridge,
      endsAt: state.since + BRIDGE_MS,
      waiting: known.filter((id) => !state.upgraded.includes(id)).length,
    },
    devices,
    alone: settled && !createdHere && !hasPeer,
  };
}
