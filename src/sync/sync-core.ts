/**
 * Platform-independent sync protocol (v4), shared by the extension's
 * SyncService and the mobile app's AndroidSync. Relay sockets, timers and
 * vault storage stay with each platform; everything that decides what goes
 * on the wire lives here, so both clients stay byte-compatible.
 *
 *   seedHash ──PBKDF2──> SyncKeys { AES-GCM key, secp256k1 Nostr key }
 *
 *   send:    SyncMessage ──sealMessage──> {n,c} ──signSyncEvent──> NostrEvent
 *   receive: NostrEvent ──verifySyncEvent──> readSyncEvent ──> dispatchMessage
 */

import * as secp256k1 from '@noble/secp256k1';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import { ChunkCollector, splitMessage } from './transport';
import {
  NOSTR_EVENT_KIND,
  SYNC_BUNDLE_VERSION,
  SYNC_EVENT_PREFIX,
  SYNC_KEY_PREFIX,
  SYNC_LOOKBACK_SECONDS,
} from './protocol';
import { type SyncDeletion } from './merge';

const KDF_ITERATIONS = 100000;
const NONCE_BYTES = 12;
const KEY_BITS = 256;
const SUBSCRIPTION_LIMIT = 50;
// Replaces a retained snapshot: valid JSON that no build can decrypt, so old
// readers skip it like any foreign message.
const WIPED_CONTENT = '{}';
// Parts beyond the current vault's size, in case the last snapshot was larger.
const WIPE_SPARE_PARTS = 1;

// Nostr event structure (NIP-01)
export interface NostrEvent {
  id: string;
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
  sig: string;
}

export interface SyncMessage {
  type: 'announce' | 'request' | 'response' | 'update' | 'device_info';
  chainId: string;
  deviceId: string;
  deviceName?: string;
  deviceType?: string;
  timestamp: number;
  payload: SyncMessagePayload;
  // Add sequence number for ordering
  sequence?: number;
  /** Set by a device that also runs v5 (the v4 bridge). Older builds ignore it. */
  v5?: boolean;
}

// Payload types for different message types
export interface SyncMessagePayload {
  action?: string;
  requestId?: string;
  bundle?: EncryptedPasskeyBundle;
}

export interface EncryptedPasskeyBundle {
  version: string;
  deviceId: string;
  timestamp: number;
  nonce: string;
  ciphertext: string;
  // SECURITY FIX: Removed passkeyIds from outside encrypted payload
  // passkeyIds are now only inside the encrypted ciphertext
  passkeyCount: number; // Only expose count, not IDs
  totpCount: number; // TOTP entry count (also only inside ciphertext)
}

/** Vault records as they travel inside a bundle. Records pass through untouched. */
export interface BundleContents<P extends { id: string }, T extends { id: string }> {
  passkeys: P[];
  totpEntries: T[];
  deletions: SyncDeletion[];
}

export interface SyncKeys {
  encryptionKey: CryptoKey;
  nostrPrivateKey: Uint8Array;
  nostrPublicKey: string;
}

/** Who this device is on the chain; stamped on every outgoing message. */
export interface SyncSender {
  chainId: string;
  deviceId: string;
  deviceName?: string;
  deviceType: string;
}

/** Platform callbacks for an incoming message. `online` is optional: mobile ignores presence. */
export interface SyncHandlers {
  device(msg: SyncMessage): Promise<void> | void;
  online?(msg: SyncMessage): Promise<void>;
  request(msg: SyncMessage): Promise<void>;
  bundle(msg: SyncMessage, bundle: EncryptedPasskeyBundle): Promise<void>;
}

/** What a verified event turned out to be. */
export type ReadResult =
  | { kind: 'message'; msg: SyncMessage }
  | { kind: 'partial'; requests: string[] }
  | { kind: 'own' }
  | { kind: 'foreign' }
  | { kind: 'undecryptable' };

function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function fromBase64(value: string): Uint8Array<ArrayBuffer> {
  const binary = atob(value);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

async function seal(key: CryptoKey, value: unknown): Promise<{ nonce: string; data: string }> {
  const nonce = crypto.getRandomValues(new Uint8Array(NONCE_BYTES));
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce },
    key,
    new TextEncoder().encode(JSON.stringify(value))
  );
  return { nonce: toBase64(nonce), data: toBase64(new Uint8Array(ciphertext)) };
}

async function open(key: CryptoKey, nonce: string, data: string): Promise<unknown> {
  const plaintext = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: fromBase64(nonce) },
    key,
    fromBase64(data)
  );
  return JSON.parse(new TextDecoder().decode(plaintext));
}

/**
 * Every device holding the mnemonic derives the SAME keys: the salt is
 * per-chain, never per-device (a per-device salt once broke sync entirely).
 */
export async function deriveSyncKeys(seedHash: string, chainId: string): Promise<SyncKeys> {
  const encoder = new TextEncoder();
  const material = await crypto.subtle.importKey('raw', encoder.encode(seedHash), 'PBKDF2', false, [
    'deriveKey',
    'deriveBits',
  ]);
  const pbkdf2 = (purpose: string) => ({
    name: 'PBKDF2',
    salt: encoder.encode(`${SYNC_KEY_PREFIX}-${chainId}-${purpose}`),
    iterations: KDF_ITERATIONS,
    hash: 'SHA-256',
  });

  const encryptionKey = await crypto.subtle.deriveKey(
    pbkdf2('enc'),
    material,
    { name: 'AES-GCM', length: KEY_BITS },
    false,
    ['encrypt', 'decrypt']
  );
  const nostrPrivateKey = new Uint8Array(
    await crypto.subtle.deriveBits(pbkdf2('nostr'), material, KEY_BITS)
  );

  // x-only pubkey (32 bytes), as Nostr/BIP340 requires
  const nostrPublicKey = bytesToHex(secp256k1.schnorr.getPublicKey(nostrPrivateKey));
  return { encryptionKey, nostrPrivateKey, nostrPublicKey };
}

function eventHash(event: Omit<NostrEvent, 'id' | 'sig'>): Uint8Array {
  const serialized = [0, event.pubkey, event.created_at, event.kind, event.tags, event.content];
  return sha256(new TextEncoder().encode(JSON.stringify(serialized)));
}

/**
 * Snapshots (update/response) are addressable per device and part, so a relay
 * retains one per device; presence and requests share the chain address.
 */
export async function signSyncEvent(
  keys: Pick<SyncKeys, 'nostrPrivateKey' | 'nostrPublicKey'>,
  chainId: string,
  deviceId: string,
  content: string,
  type?: SyncMessage['type'],
  part = 0
): Promise<NostrEvent> {
  const snapshot = type === 'update' || type === 'response';
  const tags = snapshot
    ? [
        ['d', `${SYNC_EVENT_PREFIX}-${chainId}-${deviceId}-${type}-${part}`],
        ['h', chainId],
      ]
    : [['d', `${SYNC_EVENT_PREFIX}-${chainId}`]];
  return signNostrEvent(keys, tags, content);
}

/** A NIP-01 event of our kind, signed with the given secp256k1 key. */
export async function signNostrEvent(
  keys: Pick<SyncKeys, 'nostrPrivateKey' | 'nostrPublicKey'>,
  tags: string[][],
  content: string
): Promise<NostrEvent> {
  const unsigned = {
    pubkey: keys.nostrPublicKey,
    created_at: Math.floor(Date.now() / 1000),
    kind: NOSTR_EVENT_KIND,
    tags,
    content,
  };
  const hash = eventHash(unsigned);
  const sig = await secp256k1.schnorr.signAsync(hash, keys.nostrPrivateKey);
  return { id: bytesToHex(hash), ...unsigned, sig: bytesToHex(sig) };
}

/** Only events of our kind, signed by the chain key, with an id matching their content. */
export async function verifySyncEvent(event: NostrEvent, pubkey: string): Promise<boolean> {
  try {
    if (event.kind !== NOSTR_EVENT_KIND || event.pubkey !== pubkey) {
      return false;
    }
    if (!event.id || !event.sig || !event.created_at) {
      return false;
    }

    const hash = eventHash({ ...event, tags: event.tags || [], content: event.content || '' });
    if (bytesToHex(hash) !== event.id) {
      return false;
    }
    return await secp256k1.schnorr.verifyAsync(
      hexToBytes(event.sig),
      hash,
      hexToBytes(event.pubkey)
    );
  } catch {
    return false;
  }
}

/** Recent chain traffic, plus every retained per-device snapshot regardless of age. */
/**
 * Events that replace a device's retained v4 snapshots ('update' and
 * 'response', every part) once its bridge ends. Relays keep one event per
 * address, so these overwrite the vault they held. `contents` is the vault
 * now, which sizes how many parts the last snapshot took.
 */
export async function wipeFramesV4<P extends { id: string }, T extends { id: string }>(
  keys: SyncKeys,
  chainId: string,
  deviceId: string,
  contents: BundleContents<P, T>
): Promise<NostrEvent[]> {
  const bundle = await sealBundle(keys.encryptionKey, deviceId, contents);
  const sized = await seal(keys.encryptionKey, { bundle });
  const parts = splitMessage(JSON.stringify({ n: sized.nonce, c: sized.data })).length;

  const frames: NostrEvent[] = [];
  for (const type of ['update', 'response'] as const) {
    for (let part = 0; part < parts + WIPE_SPARE_PARTS; part++) {
      frames.push(await signSyncEvent(keys, chainId, deviceId, WIPED_CONTENT, type, part));
    }
  }
  return frames;
}

export function chainFilters(chainId: string, pubkey: string): Record<string, unknown>[] {
  return [
    {
      kinds: [NOSTR_EVENT_KIND],
      '#d': [`${SYNC_EVENT_PREFIX}-${chainId}`],
      since: Math.floor(Date.now() / 1000) - SYNC_LOOKBACK_SECONDS,
      limit: SUBSCRIPTION_LIMIT,
    },
    { kinds: [NOSTR_EVENT_KIND], authors: [pubkey], '#h': [chainId] },
  ];
}

export function buildSyncMessage(
  sender: SyncSender,
  type: SyncMessage['type'],
  payload: SyncMessagePayload,
  sequence: number
): SyncMessage {
  return {
    type,
    chainId: sender.chainId,
    deviceId: sender.deviceId,
    deviceName: sender.deviceName || undefined,
    deviceType: sender.deviceType,
    timestamp: Date.now(),
    sequence,
    payload,
  };
}

export async function sealMessage(key: CryptoKey, msg: SyncMessage): Promise<string> {
  const { nonce, data } = await seal(key, msg);
  return JSON.stringify({ n: nonce, c: data });
}

export async function openMessage(key: CryptoKey, encrypted: string): Promise<SyncMessage | null> {
  try {
    const { n, c } = JSON.parse(encrypted);
    return (await open(key, n, c)) as SyncMessage;
  } catch {
    return null;
  }
}

// Record ids travel only inside the ciphertext; the envelope exposes counts.
export async function sealBundle<P extends { id: string }, T extends { id: string }>(
  key: CryptoKey,
  deviceId: string,
  contents: BundleContents<P, T>
): Promise<EncryptedPasskeyBundle> {
  const { passkeys, totpEntries, deletions } = contents;
  const { nonce, data } = await seal(key, {
    passkeys,
    deletions,
    passkeyIds: passkeys.map((p) => p.id),
    totpEntries,
    totpIds: totpEntries.map((e) => e.id),
    timestamp: Date.now(),
    deviceId,
  });
  return {
    version: SYNC_BUNDLE_VERSION,
    deviceId,
    timestamp: Date.now(),
    nonce,
    ciphertext: data,
    passkeyCount: passkeys.length,
    totpCount: totpEntries.length,
  };
}

export async function openBundle<P extends { id: string }, T extends { id: string }>(
  key: CryptoKey,
  bundle: EncryptedPasskeyBundle
): Promise<BundleContents<P, T>> {
  if (bundle.version !== SYNC_BUNDLE_VERSION) {
    throw new Error('Unsupported sync bundle version');
  }
  const payload = (await open(key, bundle.nonce, bundle.ciphertext)) as Partial<
    BundleContents<P, T>
  >;

  // v4 bundles require explicit collections; legacy peers use separate keys.
  if (Array.isArray(payload)) {
    throw new Error('Invalid v4 bundle');
  }
  return {
    passkeys: payload.passkeys || [],
    totpEntries: payload.totpEntries || [],
    deletions: payload.deletions || [],
  };
}

/**
 * Reassemble and decrypt a verified event. A split message returns the
 * relay requests for its missing parts; the caller sends them.
 */
export async function readSyncEvent(
  event: NostrEvent,
  key: CryptoKey,
  chunks: ChunkCollector,
  self: Pick<SyncSender, 'chainId' | 'deviceId'>
): Promise<ReadResult> {
  const content = chunks.accept(event.content);
  if (content === null) {
    const address = event.tags.find((tag) => tag[0] === 'd')?.[1] || '';
    return { kind: 'partial', requests: chunks.missing(event.content, address, event.pubkey) };
  }

  const msg = await openMessage(key, content);
  if (!msg) {
    return { kind: 'undecryptable' };
  }
  if (msg.deviceId === self.deviceId) {
    return { kind: 'own' };
  }
  if (msg.chainId !== self.chainId) {
    return { kind: 'foreign' };
  }
  return { kind: 'message', msg };
}

/** Route a peer's message: record the device, then act on its type. */
export async function dispatchMessage(msg: SyncMessage, handlers: SyncHandlers): Promise<void> {
  await handlers.device(msg);

  switch (msg.type) {
    case 'announce':
      if (msg.payload.action === 'online' && handlers.online) {
        await handlers.online(msg);
      }
      break;

    case 'request':
      if (msg.payload.action === 'sync') {
        await handlers.request(msg);
      }
      break;

    case 'response':
    case 'update':
      if (msg.payload.bundle) {
        await handlers.bundle(msg, msg.payload.bundle);
      }
      break;
  }
}
