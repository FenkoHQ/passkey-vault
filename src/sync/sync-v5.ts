/**
 * Sync v5 protocol core: keys, device identity, sealing, tags and the device
 * roster. Platform-independent like sync-core.ts (v4), which stays in place
 * for existing chains. Nothing here touches sockets, timers or storage.
 *
 *   seedHash ──PBKDF2 (v5 salt)──> root ──HKDF──┬─> chain key  (AES-GCM)
 *                                               └─> tag key    (HMAC, relay tags)
 *
 *   device  ──random──> secp256k1 key   signs the Nostr event (relay level)
 *                       ML-DSA-65 key   signs each message (inner signature)
 *                       X-Wing key      receives epoch keys (approval mode)
 *
 *   send:    message ──sign (ML-DSA)──> seal (AES-GCM, AAD)──> envelope
 *            ──split──> NostrEvent per part, d = <address>-<part>, h = <tag>
 *   receive: NostrEvent ──readEventV5──> verified message, or a reject reason
 *
 * The seed is the same one v4 uses, so moving to v5 needs no user action.
 * The v5 salt and HKDF labels keep every v5 key independent of the v4 keys.
 *
 * Relays never see the chain id. They see a tag derived from the seed that
 * changes every 30 days, the per-device Nostr keys and a v5 device id, none
 * of which can be computed from the v4 chain id or v4 device ids.
 *
 * Two trust modes:
 *
 *   Open (default)  every seed holder may enrol; snapshots use the chain key.
 *                   A new enrolment surfaces as a 'joined' event for the UI.
 *   Approval        snapshots use a random epoch key wrapped per approved
 *                   device with hybrid X25519 + ML-KEM-768 (X-Wing). Every
 *                   roster change is signed by a device already approved.
 *                   Evicting a device rotates the epoch key to the rest.
 *
 * WARNING: once approval mode is on, the seed phrase alone no longer joins or
 * recovers the chain. A seed holder can still enrol, but reads no snapshot
 * until an approved device approves it. If every approved device is lost,
 * the synced vault cannot be recovered from the seed; only a backup can.
 *
 * Roster changes form a hash chain from the change that turned approval mode
 * on. Two changes made from the same head fork it, and every device settles
 * on the same branch (see prefersBranch). A device meeting the chain for the
 * first time trusts the first valid history it receives, so the user should
 * confirm a new device from an approved one.
 *
 * A device cannot tell an open chain from one whose roster it has not read
 * yet, so it holds back snapshots until it has read the relays' retained
 * roster events (ChainStateV5.settled). Otherwise a device evicted from an
 * approval-mode chain could feed it vault data under the chain key.
 */

import * as secp256k1 from '@noble/secp256k1';
import { sha256 } from '@noble/hashes/sha256';
import { hmac } from '@noble/hashes/hmac';
import { hkdf } from '@noble/hashes/hkdf';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { base64ToUint8Array, uint8ArrayToBase64 } from '../utils/base64';
import { passkeyAlgorithm } from '../utils/algorithms';
import { readFolderState, type FolderState } from './folders';
import type { SharePayload } from './chains';
import { canonical, type SyncDeletion } from './merge';
import {
  NOSTR_EVENT_KIND,
  SYNC_V5_BUNDLE_VERSION,
  SYNC_V5_EVENT_PREFIX,
  SYNC_V5_KEY_PREFIX,
  SYNC_V5_MAX_SKEW_MS,
  SYNC_V5_TAG_PERIOD_SECONDS,
} from './protocol';
import { signNostrEvent, verifySyncEvent, type NostrEvent } from './sync-core';

// Same cost as v4, so deriving v5 keys takes no longer than today.
const ROOT_ITERATIONS = 100000;
const KEY_BYTES = 32;
const NONCE_BYTES = 12;
const TAG_HEX = 32;
const DEVICE_ID_HEX = 32;

// Envelope epoch for everything sealed under the chain key.
const CHAIN_EPOCH = 0;
// Address of retained-free traffic (presence, requests); one per device.
const LIVE_SLOT = 'live';
// Address bound into the AAD of a wrapped epoch key.
const EPOCH_KEY_ADDRESS = 'epoch-key';

const MESSAGE_CONTEXT = utf8(`${SYNC_V5_EVENT_PREFIX}-message`);
const ROSTER_CONTEXT = utf8(`${SYNC_V5_EVENT_PREFIX}-roster`);

export type MessageTypeV5 =
  | 'announce'
  | 'request'
  | 'response'
  | 'update'
  | 'heartbeat'
  | 'enrol'
  | 'roster';

export enum ChainMode {
  Open = 'open',
  Approval = 'approval',
}

/** Why an event or roster update was refused. */
export enum RejectReason {
  Malformed = 'malformed',
  Version = 'version',
  Decrypt = 'decrypt',
  Binding = 'binding',
  UnknownDevice = 'unknown-device',
  Signature = 'signature',
  Unapproved = 'unapproved',
  Epoch = 'epoch',
  Conflict = 'conflict',
  /** A snapshot that arrived before the roster was read; read it again once settled. */
  Unsettled = 'unsettled',
}

export enum PeerSync {
  InSync = 'in-sync',
  Diverged = 'diverged',
}

/** Persist with the vault, encrypted like any other secret. Hex 32-byte seeds. */
export interface DeviceSecrets {
  nostr: string;
  dsa: string;
  kem: string;
}

/** A device's public keys, as published in its enrolment record. */
export interface DeviceCard {
  id: string;
  nostr: string;
  dsa: string;
  kem: string;
  name?: string;
  type?: string;
}

export interface DeviceIdentity {
  card: DeviceCard;
  nostrPrivateKey: Uint8Array;
  nostrPublicKey: string;
  dsaSecret: Uint8Array;
  kemSecret: Uint8Array;
}

export interface ChainKeysV5 {
  chainId: string;
  chainKey: CryptoKey;
  tagKey: Uint8Array;
}

export interface RosterV5 {
  mode: ChainMode;
  epoch: number;
  /** Digest of the last applied roster change; '' before approval mode. */
  head: string;
  /** Every enrolled device, approved or not. */
  devices: Record<string, DeviceCard>;
  approved: string[];
  /** Every applied change, oldest first, so a device far behind can verify the chain. */
  history: RosterChange[];
}

/** What a device needs to send and receive on one chain. */
export interface ChainStateV5 {
  keys: ChainKeysV5;
  self: DeviceIdentity;
  roster: RosterV5;
  /** Raw epoch key for roster.epoch, when this device is approved. */
  epochKey: Uint8Array | null;
  /**
   * Whether this session has applied every retained roster event on its
   * relays (after their end of stored events). Not persisted: each session
   * starts unsettled, and while the roster says open, snapshots are held back.
   */
  settled: boolean;
}

interface WrappedKey {
  k: string;
  n: string;
  c: string;
}

/** One signed step of the approval-mode roster, chained by `prev`. */
interface RosterChange {
  chainId: string;
  epoch: number;
  prev: string;
  mode: ChainMode;
  approved: DeviceCard[];
  /** Digest of the wrapped keys, which only the latest change carries. */
  wraps: string;
  by: string;
  at: number;
  sig?: string;
}

/** Payload of a 'roster' message: the change history and the current key wraps. */
export interface RosterUpdate {
  history: RosterChange[];
  wraps: Record<string, WrappedKey>;
}

export interface BundleV5<P, T> {
  version: string;
  passkeys: P[];
  totpEntries: T[];
  deletions: SyncDeletion[];
  folders: FolderState;
  /** COSE algorithm per passkey id; records without one are ES256. */
  algorithms: Record<string, number>;
  /** Collection bindings and unshare marks for this chain (see chains.ts). */
  share?: SharePayload;
}

export interface PayloadV5 {
  action?: string;
  requestId?: string;
  bundle?: BundleV5<{ id: string }, { id: string }>;
  digest?: string;
  card?: DeviceCard;
  /** On an enrolment: whether the sender's v4 bridge runs. */
  bridge?: boolean;
  roster?: RosterUpdate;
}

export interface SyncMessageV5 {
  v: string;
  type: MessageTypeV5;
  chainId: string;
  deviceId: string;
  timestamp: number;
  sequence: number;
  payload: PayloadV5;
  sig?: string;
}

/** A UI notice raised by enrolment or a roster change. */
export interface DeviceEvent {
  kind: 'joined' | 'pending' | 'approved' | 'evicted';
  device: DeviceCard;
}

export type ReadV5 =
  | { kind: 'message'; msg: SyncMessageV5 }
  | { kind: 'own' }
  | { kind: 'rejected'; reason: RejectReason };

export type RosterResult =
  | { kind: 'applied'; roster: RosterV5; epochKey: Uint8Array | null; events: DeviceEvent[] }
  | { kind: 'rejected'; reason: RejectReason };

interface Envelope {
  v: string;
  d: string;
  e: number;
  n: string;
  c: string;
}

function utf8(value: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(value);
}

function digestOf(value: unknown): Uint8Array {
  return sha256(utf8(canonical(value)));
}

function isObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function unsigned<T extends { sig?: string }>(value: T): Omit<T, 'sig'> {
  const copy = { ...value };
  delete copy.sig;
  return copy;
}

function sign(value: { sig?: string }, secret: Uint8Array, context: Uint8Array): string {
  const sig = ml_dsa65.sign(digestOf(unsigned(value)), secret, { context });
  return uint8ArrayToBase64(sig);
}

function verify(value: { sig?: string }, publicKey: string, context: Uint8Array): boolean {
  try {
    return ml_dsa65.verify(
      base64ToUint8Array(value.sig || ''),
      digestOf(unsigned(value)),
      base64ToUint8Array(publicKey),
      { context }
    );
  } catch {
    return false;
  }
}

/**
 * Associated data for every v5 ciphertext: a message moved to another chain,
 * device, epoch or address no longer decrypts.
 */
function associatedData(chainId: string, deviceId: string, epoch: number, address: string) {
  return utf8(canonical([SYNC_V5_BUNDLE_VERSION, chainId, deviceId, epoch, address]));
}

async function aesKey(raw: Uint8Array | CryptoKey): Promise<CryptoKey> {
  if (ArrayBuffer.isView(raw)) {
    return crypto.subtle.importKey('raw', new Uint8Array(raw), 'AES-GCM', false, [
      'encrypt',
      'decrypt',
    ]);
  }
  return raw;
}

async function encrypt(
  key: Uint8Array | CryptoKey,
  plaintext: Uint8Array,
  aad: Uint8Array
): Promise<{ n: string; c: string }> {
  const nonce = crypto.getRandomValues(new Uint8Array(NONCE_BYTES));
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: new Uint8Array(aad) },
    await aesKey(key),
    new Uint8Array(plaintext)
  );
  return { n: uint8ArrayToBase64(nonce), c: uint8ArrayToBase64(new Uint8Array(ciphertext)) };
}

async function decrypt(
  key: Uint8Array | CryptoKey,
  sealed: { n: string; c: string },
  aad: Uint8Array
): Promise<Uint8Array> {
  const plaintext = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: new Uint8Array(base64ToUint8Array(sealed.n)),
      additionalData: new Uint8Array(aad),
    },
    await aesKey(key),
    new Uint8Array(base64ToUint8Array(sealed.c))
  );
  return new Uint8Array(plaintext);
}

// ── Keys ────────────────────────────────────────────────────────────────

/**
 * Chain keys from the same seed hash v4 uses. The salt carries the v5
 * prefix, so the root shares nothing with any v4 key.
 */
export async function deriveChainKeysV5(seedHash: string, chainId: string): Promise<ChainKeysV5> {
  const material = await crypto.subtle.importKey('raw', utf8(seedHash), 'PBKDF2', false, [
    'deriveBits',
  ]);
  const root = new Uint8Array(
    await crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: utf8(`${SYNC_V5_KEY_PREFIX}-${chainId}-root`),
        iterations: ROOT_ITERATIONS,
        hash: 'SHA-256',
      },
      material,
      KEY_BYTES * 8
    )
  );

  const expand = (purpose: string) =>
    hkdf(sha256, root, undefined, `${SYNC_V5_KEY_PREFIX}-${purpose}`, KEY_BYTES);
  const chainKey = await aesKey(expand('chain'));
  const tagKey = expand('tag');
  root.fill(0);
  return { chainId, chainKey, tagKey };
}

// ── Device identity ─────────────────────────────────────────────────────

/** Fresh random keys for this device. Never derived from the seed. */
export function createDeviceSecrets(): DeviceSecrets {
  return {
    nostr: bytesToHex(secp256k1.utils.randomSecretKey()),
    dsa: bytesToHex(crypto.getRandomValues(new Uint8Array(KEY_BYTES))),
    kem: bytesToHex(crypto.getRandomValues(new Uint8Array(KEY_BYTES))),
  };
}

// The id commits to all three public keys, so no seed holder can enrol
// under another device's id.
function deviceIdOf(card: Pick<DeviceCard, 'nostr' | 'dsa' | 'kem'>): string {
  const digest = sha256(utf8(`${SYNC_V5_KEY_PREFIX}-device|${card.nostr}|${card.dsa}|${card.kem}`));
  return bytesToHex(digest).slice(0, DEVICE_ID_HEX);
}

function isValidCard(card: unknown): card is DeviceCard {
  if (!isObject(card)) {
    return false;
  }
  const { id, nostr, dsa, kem } = card;
  if (typeof id !== 'string' || typeof nostr !== 'string') {
    return false;
  }
  if (typeof dsa !== 'string' || typeof kem !== 'string') {
    return false;
  }
  return deviceIdOf({ nostr, dsa, kem }) === id;
}

export function loadDevice(secrets: DeviceSecrets, name?: string, type?: string): DeviceIdentity {
  const nostrPrivateKey = hexToBytes(secrets.nostr);
  const nostrPublicKey = bytesToHex(secp256k1.schnorr.getPublicKey(nostrPrivateKey));
  const dsa = ml_dsa65.keygen(hexToBytes(secrets.dsa));
  const kemSecret = hexToBytes(secrets.kem);
  const kemPublic = ml_kem768_x25519.getPublicKey(kemSecret);

  const keys = {
    nostr: nostrPublicKey,
    dsa: uint8ArrayToBase64(dsa.publicKey),
    kem: uint8ArrayToBase64(kemPublic),
  };
  const card: DeviceCard = { id: deviceIdOf(keys), ...keys, name, type };
  return { card, nostrPrivateKey, nostrPublicKey, dsaSecret: dsa.secretKey, kemSecret };
}

// ── Relay tags ──────────────────────────────────────────────────────────

export function tagPeriod(now = Date.now()): number {
  return Math.floor(now / 1000 / SYNC_V5_TAG_PERIOD_SECONDS);
}

function periodTag(tagKey: Uint8Array, period: number): string {
  const mac = hmac(sha256, tagKey, utf8(`${SYNC_V5_EVENT_PREFIX}-tag|${period}`));
  return bytesToHex(mac).slice(0, TAG_HEX);
}

/**
 * Tag to publish under, and tags to subscribe to: the current and previous
 * period, plus the next one when a peer whose clock runs ahead within the
 * skew bound may already have rotated.
 */
export function chainTags(
  tagKey: Uint8Array,
  now = Date.now()
): { publish: string; subscribe: string[] } {
  const period = tagPeriod(now);
  const subscribe = [periodTag(tagKey, period), periodTag(tagKey, period - 1)];
  if (tagPeriod(now + SYNC_V5_MAX_SKEW_MS) > period) {
    subscribe.push(periodTag(tagKey, period + 1));
  }
  return { publish: subscribe[0], subscribe };
}

/**
 * Whether retained events (snapshots, enrolment, roster, heartbeat) must be
 * republished under the current tag. Call with the period they were last
 * published in; after a rotation, peers stop subscribing two periods back.
 */
export function needsRepublish(publishedPeriod: number | null, now = Date.now()): boolean {
  return publishedPeriod === null || publishedPeriod < tagPeriod(now);
}

/** One filter covers every device: retained events replace per (author, d). */
export function subscriptionV5(tags: string[]): Record<string, unknown>[] {
  return [{ kinds: [NOSTR_EVENT_KIND], '#h': tags }];
}

// ── Messages ────────────────────────────────────────────────────────────

function slotOf(type: MessageTypeV5): string {
  return type === 'announce' || type === 'request' ? LIVE_SLOT : type;
}

/** Event address for a message type; parts append "-<n>" in the d tag. */
export function eventAddressV5(tag: string, type: MessageTypeV5): string {
  return `${SYNC_V5_EVENT_PREFIX}-${tag}-${slotOf(type)}`;
}

function addressOf(event: NostrEvent): string | null {
  const d = event.tags.find((tag) => tag[0] === 'd')?.[1];
  const h = event.tags.find((tag) => tag[0] === 'h')?.[1];
  if (!d || !h) {
    return null;
  }
  const address = d.slice(0, d.lastIndexOf('-'));
  return address.startsWith(`${SYNC_V5_EVENT_PREFIX}-${h}-`) ? address : null;
}

function isSnapshot(type: MessageTypeV5): boolean {
  return type === 'update' || type === 'response';
}

/** A message from this device, carrying its one inner signature. */
export function buildMessageV5(
  state: ChainStateV5,
  type: MessageTypeV5,
  payload: PayloadV5,
  sequence: number,
  now = Date.now()
): SyncMessageV5 {
  const msg: SyncMessageV5 = {
    v: SYNC_V5_BUNDLE_VERSION,
    type,
    chainId: state.keys.chainId,
    deviceId: state.self.card.id,
    timestamp: now,
    sequence,
    payload,
  };
  return { ...msg, sig: sign(msg, state.self.dsaSecret, MESSAGE_CONTEXT) };
}

/**
 * Encrypt a signed message for `address`. Snapshots in approval mode use
 * the epoch key; everything else uses the chain key.
 */
export async function sealMessageV5(
  state: ChainStateV5,
  msg: SyncMessageV5,
  address: string
): Promise<string> {
  let epoch = CHAIN_EPOCH;
  let key: Uint8Array | CryptoKey = state.keys.chainKey;
  if (isSnapshot(msg.type) && state.roster.mode === ChainMode.Approval) {
    if (!state.epochKey) {
      throw new Error('This device is not approved to share the vault');
    }
    epoch = state.roster.epoch;
    key = state.epochKey;
  }

  const aad = associatedData(state.keys.chainId, msg.deviceId, epoch, address);
  const { n, c } = await encrypt(key, utf8(JSON.stringify(msg)), aad);
  const envelope: Envelope = { v: SYNC_V5_BUNDLE_VERSION, d: msg.deviceId, e: epoch, n, c };
  return JSON.stringify(envelope);
}

/** Nostr event for one part of a sealed message, signed by this device. */
export function signEventV5(
  state: ChainStateV5,
  address: string,
  tag: string,
  content: string,
  part = 0
): Promise<NostrEvent> {
  const tags = [
    ['d', `${address}-${part}`],
    ['h', tag],
  ];
  return signNostrEvent(state.self, tags, content);
}

function readEnvelope(content: string): Envelope | null {
  try {
    const value = JSON.parse(content);
    if (!isObject(value) || typeof value.d !== 'string' || !Number.isInteger(value.e)) {
      return null;
    }
    if (typeof value.v !== 'string' || typeof value.n !== 'string' || typeof value.c !== 'string') {
      return null;
    }
    return value as unknown as Envelope;
  } catch {
    return null;
  }
}

function envelopeKey(state: ChainStateV5, epoch: number): Uint8Array | CryptoKey | null {
  if (epoch === CHAIN_EPOCH) {
    return state.keys.chainKey;
  }
  return epoch === state.roster.epoch ? state.epochKey : null;
}

// The key a message must verify under: its own card when enrolling, else the roster's.
function signerCard(state: ChainStateV5, msg: SyncMessageV5): DeviceCard | RejectReason {
  if (msg.type !== 'enrol') {
    return state.roster.devices[msg.deviceId] ?? RejectReason.UnknownDevice;
  }
  const card = msg.payload.card;
  return isValidCard(card) && card.id === msg.deviceId ? card : RejectReason.Binding;
}

/**
 * Verify, decrypt and authenticate one event. `content` is the reassembled
 * message when it arrived in parts; each part's event must have passed
 * verifySyncEvent against its own author.
 */
export async function readEventV5(
  state: ChainStateV5,
  event: NostrEvent,
  content = event.content
): Promise<ReadV5> {
  const reject = (reason: RejectReason): ReadV5 => ({ kind: 'rejected', reason });
  if (!(await verifySyncEvent(event, event.pubkey))) {
    return reject(RejectReason.Signature);
  }
  const address = addressOf(event);
  const envelope = readEnvelope(content);
  if (!address || !envelope) {
    return reject(RejectReason.Malformed);
  }
  if (envelope.v !== SYNC_V5_BUNDLE_VERSION) {
    return reject(RejectReason.Version);
  }

  const key = envelopeKey(state, envelope.e);
  if (!key) {
    return reject(RejectReason.Epoch);
  }
  let msg: SyncMessageV5;
  try {
    const aad = associatedData(state.keys.chainId, envelope.d, envelope.e, address);
    msg = JSON.parse(new TextDecoder().decode(await decrypt(key, envelope, aad)));
  } catch {
    return reject(RejectReason.Decrypt);
  }

  // The AAD covered the envelope; the message inside must agree with it.
  if (!isObject(msg) || msg.v !== SYNC_V5_BUNDLE_VERSION || !isObject(msg.payload)) {
    return reject(RejectReason.Malformed);
  }
  if (msg.deviceId !== envelope.d || msg.chainId !== state.keys.chainId) {
    return reject(RejectReason.Binding);
  }
  if (!address.endsWith(`-${slotOf(msg.type)}`)) {
    return reject(RejectReason.Binding);
  }
  // Vault data travels only in snapshots, which the trust checks below cover.
  if (msg.payload.bundle !== undefined && !isSnapshot(msg.type)) {
    return reject(RejectReason.Malformed);
  }
  if (msg.deviceId === state.self.card.id) {
    return { kind: 'own' };
  }

  const card = signerCard(state, msg);
  if (typeof card === 'string') {
    return reject(card);
  }
  if (card.nostr !== event.pubkey) {
    return reject(RejectReason.Binding);
  }
  if (!verify(msg, card.dsa, MESSAGE_CONTEXT)) {
    return reject(RejectReason.Signature);
  }

  // In approval mode only approved devices may publish the vault.
  const approval = state.roster.mode === ChainMode.Approval;
  if (isSnapshot(msg.type) && approval) {
    if (envelope.e !== state.roster.epoch || !state.roster.approved.includes(msg.deviceId)) {
      return reject(RejectReason.Unapproved);
    }
  }
  if (isSnapshot(msg.type) && !approval && envelope.e !== CHAIN_EPOCH) {
    return reject(RejectReason.Epoch);
  }
  if (isSnapshot(msg.type) && !approval && !state.settled) {
    return reject(RejectReason.Unsettled);
  }
  return { kind: 'message', msg };
}

// ── Roster ──────────────────────────────────────────────────────────────

export function createRoster(): RosterV5 {
  return {
    mode: ChainMode.Open,
    epoch: CHAIN_EPOCH,
    head: '',
    devices: {},
    approved: [],
    history: [],
  };
}

/**
 * Record a device's enrolment. In open mode a new device is trusted at once
 * and reported as 'joined'; in approval mode it waits as 'pending'.
 */
export function applyEnrolment(
  roster: RosterV5,
  card: DeviceCard
): { roster: RosterV5; event: DeviceEvent | null } {
  if (!isValidCard(card)) {
    return { roster, event: null };
  }
  const known = Boolean(roster.devices[card.id]);
  const next = { ...roster, devices: { ...roster.devices, [card.id]: card } };
  if (known) {
    return { roster: next, event: null };
  }
  const kind = roster.mode === ChainMode.Approval ? 'pending' : 'joined';
  return { roster: next, event: { kind, device: card } };
}

/** Per peer, whether its last heartbeat digest matches this device's vault. */
export function peerSyncStates(
  localDigest: string,
  heard: Record<string, string>
): Record<string, PeerSync> {
  const states: Record<string, PeerSync> = {};
  for (const [deviceId, digest] of Object.entries(heard)) {
    states[deviceId] = digest === localDigest ? PeerSync.InSync : PeerSync.Diverged;
  }
  return states;
}

async function wrapEpochKey(
  chainId: string,
  epoch: number,
  card: DeviceCard,
  epochKey: Uint8Array
): Promise<WrappedKey> {
  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(base64ToUint8Array(card.kem));
  const aad = associatedData(chainId, card.id, epoch, EPOCH_KEY_ADDRESS);
  const { n, c } = await encrypt(sharedSecret, epochKey, aad);
  sharedSecret.fill(0);
  return { k: uint8ArrayToBase64(cipherText), n, c };
}

async function unwrapEpochKey(
  state: ChainStateV5,
  epoch: number,
  wrapped: WrappedKey | undefined
): Promise<Uint8Array | null> {
  if (!wrapped) {
    return null;
  }
  try {
    const secret = ml_kem768_x25519.decapsulate(
      base64ToUint8Array(wrapped.k),
      state.self.kemSecret
    );
    const aad = associatedData(state.keys.chainId, state.self.card.id, epoch, EPOCH_KEY_ADDRESS);
    const key = await decrypt(secret, wrapped, aad);
    secret.fill(0);
    return key.length === KEY_BYTES ? key : null;
  } catch {
    return null;
  }
}

function changeDigest(change: RosterChange): string {
  return bytesToHex(digestOf(change));
}

/**
 * Start approval mode, approve a device or evict one: a new epoch whose
 * random key is wrapped to exactly `approved`. This device must be approved
 * already, or enrolled while the chain is open, and must stay approved.
 */
export async function rotateEpoch(
  state: ChainStateV5,
  approved: string[],
  now = Date.now()
): Promise<{ update: RosterUpdate; roster: RosterV5; epochKey: Uint8Array }> {
  const { roster, self } = state;
  const members = [...new Set(approved)].sort();
  const cards = members.map((id) => roster.devices[id]);
  if (cards.some((card) => !card)) {
    throw new Error('Only enrolled devices can be approved');
  }
  if (!members.includes(self.card.id)) {
    throw new Error('This device must stay approved');
  }
  const trusted =
    roster.mode === ChainMode.Open
      ? self.card.id in roster.devices
      : roster.approved.includes(self.card.id);
  if (!trusted) {
    throw new Error('This device is not approved to change the roster');
  }

  const epoch = roster.epoch + 1;
  const epochKey = crypto.getRandomValues(new Uint8Array(KEY_BYTES));
  const wraps: Record<string, WrappedKey> = {};
  for (const card of cards) {
    wraps[card.id] = await wrapEpochKey(state.keys.chainId, epoch, card, epochKey);
  }

  const change: RosterChange = {
    chainId: state.keys.chainId,
    epoch,
    prev: roster.head,
    mode: ChainMode.Approval,
    approved: cards,
    wraps: bytesToHex(digestOf(wraps)),
    by: self.card.id,
    at: now,
  };
  change.sig = sign(change, self.dsaSecret, ROSTER_CONTEXT);

  const next: RosterV5 = {
    mode: ChainMode.Approval,
    epoch,
    head: changeDigest(change),
    devices: roster.devices,
    approved: members,
    history: [...roster.history, change],
  };
  return { update: { history: next.history, wraps }, roster: next, epochKey };
}

// Who may sign the change after `roster`: an approved device, or, to turn
// approval mode on, a device that approves itself in that first change.
function changeSigner(roster: RosterV5, change: RosterChange): DeviceCard | null {
  if (roster.mode === ChainMode.Approval) {
    return roster.approved.includes(change.by) ? (roster.devices[change.by] ?? null) : null;
  }
  return change.approved.find((card) => card.id === change.by) ?? null;
}

function isValidChange(value: unknown): value is RosterChange {
  if (!isObject(value) || !Number.isInteger(value.epoch) || typeof value.prev !== 'string') {
    return false;
  }
  if (typeof value.by !== 'string' || typeof value.wraps !== 'string') {
    return false;
  }
  return value.mode === ChainMode.Approval && Array.isArray(value.approved);
}

function deviceEvents(before: RosterV5, after: RosterV5): DeviceEvent[] {
  const events: DeviceEvent[] = [];
  for (const id of after.approved) {
    if (!before.approved.includes(id)) {
      events.push({ kind: 'approved', device: after.devices[id] });
    }
  }
  for (const id of before.approved) {
    if (!after.approved.includes(id) && before.devices[id]) {
      events.push({ kind: 'evicted', device: before.devices[id] });
    }
  }
  return events;
}

// The roster as it stood after the first `count` changes of its history.
function rosterAt(roster: RosterV5, count: number): RosterV5 {
  if (count === roster.history.length) {
    return roster;
  }
  if (count === 0) {
    return { ...createRoster(), devices: roster.devices };
  }
  const change = roster.history[count - 1];
  return {
    mode: ChainMode.Approval,
    epoch: change.epoch,
    head: changeDigest(change),
    devices: roster.devices,
    approved: change.approved.map((card) => card.id).sort(),
    history: roster.history.slice(0, count),
  };
}

// Why `change` cannot follow `roster`, or null when it can.
function changeFault(roster: RosterV5, change: RosterChange, chainId: string): RejectReason | null {
  if (change.epoch !== roster.epoch + 1 || change.prev !== roster.head) {
    return RejectReason.Epoch;
  }
  if (change.chainId !== chainId || !change.approved.every(isValidCard)) {
    return RejectReason.Binding;
  }
  const signer = changeSigner(roster, change);
  if (!signer) {
    return RejectReason.Unapproved;
  }
  return verify(change, signer.dsa, ROSTER_CONTEXT) ? null : RejectReason.Signature;
}

function nextRoster(roster: RosterV5, change: RosterChange): RosterV5 {
  const devices = { ...roster.devices };
  for (const card of change.approved) {
    devices[card.id] = card;
  }
  return {
    mode: ChainMode.Approval,
    epoch: change.epoch,
    head: changeDigest(change),
    devices,
    approved: change.approved.map((card) => card.id).sort(),
    history: [...roster.history, change],
  };
}

/**
 * Whether branch `theirs` replaces `ours`, two histories that part at index
 * `fork`. Both sides evaluate the same two heads, so every device that has
 * seen both branches keeps the same one:
 *
 *   1. A branch that no longer approves the author of the other branch's
 *      first change wins: that author was shut out, so it cannot use a fork
 *      from an epoch where it was still approved to undo its eviction. When
 *      both branches shut out each other's author, each side keeps its own.
 *   2. Otherwise both authors are trusted on both branches and acted at the
 *      same time. The smaller approved set wins, so an eviction is never
 *      undone by a concurrent approval, then the lower digest.
 *
 * The losing branch's changes are undone; the events report it, and their
 * author should make them again on the winning head.
 */
function prefersBranch(ours: RosterV5, theirs: RosterV5, fork: number): boolean {
  const mine = ours.history[fork];
  const other = theirs.history[fork];
  const oursShutsOut = !ours.approved.includes(other.by);
  const theirsShutsOut = !theirs.approved.includes(mine.by);
  if (oursShutsOut || theirsShutsOut) {
    return theirsShutsOut && !oursShutsOut;
  }
  if (mine.approved.length !== other.approved.length) {
    return other.approved.length < mine.approved.length;
  }
  return changeDigest(other) < changeDigest(mine);
}

/**
 * Apply a roster update carrying the full history from epoch 1. Each change
 * must link to the one before it and be signed by a device approved there.
 * A history that forks from this device's is resolved by prefersBranch;
 * when this device's branch wins the update is refused as a conflict.
 */
export async function applyRosterUpdate(
  state: ChainStateV5,
  update: RosterUpdate
): Promise<RosterResult> {
  const reject = (reason: RejectReason): RosterResult => ({ kind: 'rejected', reason });
  if (!isObject(update) || !Array.isArray(update.history) || !isObject(update.wraps)) {
    return reject(RejectReason.Malformed);
  }
  if (!update.history.every(isValidChange)) {
    return reject(RejectReason.Malformed);
  }
  const history = [...update.history].sort((a, b) => a.epoch - b.epoch);
  if (!history.every((change, index) => change.epoch === index + 1)) {
    return reject(RejectReason.Epoch);
  }

  // Where the two histories part; nothing new when theirs is a prefix of ours.
  const local = state.roster;
  let fork = 0;
  while (
    fork < history.length &&
    fork < local.history.length &&
    changeDigest(history[fork]) === changeDigest(local.history[fork])
  ) {
    fork++;
  }
  if (fork === history.length) {
    return { kind: 'applied', roster: local, epochKey: state.epochKey, events: [] };
  }

  // Replay their branch from the common ancestor.
  let roster = rosterAt(local, fork);
  for (const change of history.slice(fork)) {
    const fault = changeFault(roster, change, state.keys.chainId);
    if (fault) {
      return reject(fault);
    }
    roster = nextRoster(roster, change);
  }
  if (fork < local.history.length && !prefersBranch(local, roster, fork)) {
    return reject(RejectReason.Conflict);
  }

  const latest = history[history.length - 1];
  if (bytesToHex(digestOf(update.wraps)) !== latest.wraps) {
    return reject(RejectReason.Binding);
  }
  const epochKey = await unwrapEpochKey(state, roster.epoch, update.wraps[state.self.card.id]);
  return { kind: 'applied', roster, epochKey, events: deviceEvents(state.roster, roster) };
}

// ── Bundles ─────────────────────────────────────────────────────────────

/** Vault contents for a v5 snapshot, with each passkey's algorithm alongside. */
export function buildBundleV5<
  P extends { id: string; algorithm?: unknown },
  T extends { id: string },
>(contents: Omit<BundleV5<P, T>, 'version' | 'algorithms'>): BundleV5<P, T> {
  const algorithms: Record<string, number> = {};
  for (const passkey of contents.passkeys) {
    algorithms[passkey.id] = passkeyAlgorithm(passkey);
  }
  return { version: SYNC_V5_BUNDLE_VERSION, ...contents, algorithms };
}

/** A peer's v5 bundle, normalised. Any other version is refused. */
export function readBundleV5<P extends { id: string }, T extends { id: string }>(
  value: unknown
): BundleV5<P, T> {
  if (!isObject(value) || value.version !== SYNC_V5_BUNDLE_VERSION) {
    throw new Error('Unsupported sync bundle version');
  }
  const list = <R>(items: unknown): R[] => (Array.isArray(items) ? (items as R[]) : []);
  const algorithms: Record<string, number> = {};
  for (const [id, alg] of Object.entries(isObject(value.algorithms) ? value.algorithms : {})) {
    if (Number.isInteger(alg)) {
      algorithms[id] = alg as number;
    }
  }
  return {
    version: SYNC_V5_BUNDLE_VERSION,
    passkeys: list<P>(value.passkeys),
    totpEntries: list<T>(value.totpEntries),
    deletions: list<SyncDeletion>(value.deletions),
    folders: readFolderState(value.folders),
    algorithms,
    // Checked field by field where it is used (scopeIncoming).
    share: isObject(value.share) ? (value.share as unknown as SharePayload) : undefined,
  };
}
