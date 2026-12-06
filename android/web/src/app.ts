import {
  ChunkCollector,
  Delivery,
  splitMessage,
  MAX_EVENT_BYTES,
} from '../../../src/sync/transport';
import { cleanSyncConfig } from '../../../src/sync/config';
import {
  SYNC_SEND_INTERVAL_MS,
  SYNC_HEARTBEAT_MS,
  SYNC_RECONNECT_MS,
  MAX_SYNC_EVENTS,
} from '../../../src/sync/protocol';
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
  type SyncKeys,
  type SyncMessage,
  type SyncMessagePayload,
} from '../../../src/sync/sync-core';
import {
  restoreRecord,
  mergeRecords,
  mergeDeletions,
  vaultDigest,
  SYNC_DELETIONS_KEY,
  type RecordOrder,
  type SyncDeletion,
} from '../../../src/sync/merge';
import {
  SyncAction,
  SyncSessionV5,
  isEventV5,
  type SessionHostV5,
  type VaultContentsV5,
} from '../../../src/sync/sync-session';
import {
  BridgeEnd,
  ChainOrigin,
  SYNC_STATE_KEY,
  bridgePasskeys,
  canWriteOver,
  createSyncState,
  describeSync,
  readSyncState,
  syncStateKey,
  type SyncStateV5,
} from '../../../src/sync/sync-state';
import {
  ChainRole,
  SHARES_STORAGE_KEY,
  bindCollection,
  chainSet,
  collectionChains,
  forgetChain,
  readExtraChains,
  readShares,
  scopeIncoming,
  scopeOutgoing,
  type ChainSet,
  type ExtraChain,
  type ShareState,
} from '../../../src/sync/chains';
import { ChainMode, PeerSync } from '../../../src/sync/sync-v5';
import {
  AlertKind,
  DIVERGENCE_ALERT_MS,
  JournalKind,
  RelayState,
  SYNC_JOURNAL_KEY,
  SyncMonitor,
  WRITE_ALERT_MS,
  journalExport,
  snapshotCounts,
  type JournalEntry,
  type MonitorReport,
  type SyncAlert,
} from '../../../src/sync/sync-monitor';
import { repairCredentialIds } from '../../../src/sync/credential-ids';
import {
  buildBackup,
  buildEnvelope,
  DEFAULT_BACKUP_KDF,
  readBackup,
  readEnvelope,
  UnsupportedBackupError,
  type BackupApp,
  type BackupKdf,
  type BackupVault,
  type SealedBackup,
} from '../../../src/porting/backup-format';
import { isSupportedAlgorithm, passkeyAlgorithm } from '../../../src/utils/algorithms';
import {
  createFolder,
  deleteFolder,
  fileRecord,
  folderLookup,
  folderScope,
  folderTree,
  mergeFolderState,
  moveFolder,
  readFolderState,
  renameFolder,
  restoreFolders,
  FolderError,
  FOLDERS_STORAGE_KEY,
  MAX_FOLDER_DEPTH,
  type FolderNode,
  type FolderState,
} from '../../../src/sync/folders';
import { bytesToHex } from '@noble/hashes/utils';
import {
  generateMnemonic,
  validateMnemonic,
  mnemonicToBytes,
  deriveEd25519Keypair,
} from '../../../src/crypto/bip39';
import {
  base32Decode,
  checkSetupKey,
  generateHotp,
  generateTotp,
  parseOtpauth,
  timeRemaining,
} from '../../../src/crypto/totp';

declare const jsQR:
  | undefined
  | ((data: Uint8ClampedArray, width: number, height: number) => { data: string } | null);

declare const __APP_VERSION__: string;

declare global {
  interface Window {
    AndroidBridge?: {
      copyText(value: string): void;
      toast(value: string): void;
      saveFile?(suggestedName: string, mimeType: string, content: string): void;
      loadVaultSnapshot?(): string;
      resetVault?(): void;
      saveVaultSnapshot?(
        passkeysJson: string,
        totpJson: string,
        syncConfigJson: string,
        syncDevicesJson: string,
        customRelaysJson: string
      ): void;
      canUseBiometrics?(): boolean;
      requestBiometricUnlock?(): void;
    };
    __fenkoNativeRefresh?: (snapshot?: string) => void;
    __fenkoBiometricResult?: (ok: boolean) => void;
  }
}

type Tab = 'vault' | 'add' | 'sync' | 'tools';
type TotpAlgorithm = 'SHA1' | 'SHA256' | 'SHA512';

interface StoredTotpEntry {
  id: string;
  type: 'totp' | 'hotp';
  issuer: string;
  account: string;
  secretB64: string;
  algorithm: TotpAlgorithm;
  digits: number;
  period: number;
  counter: number;
  createdAt: number;
  lastUsed?: number;
  updatedAt?: number;
}

interface StoredPasskey {
  id: string;
  credentialId: string;
  type: string;
  rpId: string;
  origin: string;
  user: {
    id: string | null;
    name: string;
    displayName: string;
  };
  privateKey: string;
  publicKey: string;
  createdAt: number;
  updatedAt?: number;
  counter: number;
  prfKey?: string;
  algorithm?: number; // COSE id; absent means ES256
  syncSource?: string;
  syncTimestamp?: number;
}

interface SyncConfig {
  enabled: boolean;
  chainId: string | null;
  deviceId: string | null;
  deviceName: string | null;
  seedHash: string | null;
  /** Chains beside the default one (see sync/chains.ts). Absent before multi-chain sync. */
  chains?: ExtraChainConfig[];
}

/** An extra chain; its seed sits beside it, as the default chain's does. */
type ExtraChainConfig = ExtraChain & { seedHash: string };

interface SyncDevice {
  id: string;
  name: string;
  deviceType: string;
  publicKey: string;
  createdAt: number;
  lastSeen: number;
  isThisDevice: boolean;
}

interface SyncChain {
  id: string;
  createdAt: number;
  seedHash: string;
  devices: SyncDevice[];
}

const PASSKEY_STORAGE_KEY = 'passkeys';
const TOTP_STORAGE_KEY = 'totp_entries';
const SYNC_CONFIG_KEY = 'sync_config';
const SYNC_DEVICES_KEY = 'sync_devices';
const CUSTOM_RELAYS_KEY = 'custom_relays';
const LEGACY_LOCK_KEY = 'android_vault_lock';
const LOCKED_FLAG_KEY = 'android_vault_locked';
const AUTOLOCK_KEY = 'android_auto_lock_minutes';
const RECYCLE_BIN_KEY = 'recycle_bin';
// Records unshared from every chain this device is on: removed here, not deleted.
// Mirrored to the native store so it does not bring them back.
const SYNC_DROPS_KEY = 'sync_drops';
const RECYCLE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const FEEDBACK_URL = 'https://tally.so/r/zxAJYM';
const BACKUP_TOO_NEW_MESSAGE =
  'This backup was made by a newer version of Fenko Vault. Update this app, then import it again. Nothing was imported.';

let lastActivityAt = Date.now();
const DEFAULT_RELAYS = [
  'wss://vaultsync.fenko.nz',
  'wss://relay.damus.io',
  'wss://nos.lol',
  'wss://relay.nostr.band',
];

const state = {
  tab: 'vault' as Tab,
  unlocked: true,
  status: '',
  statusKind: 'status' as 'status' | 'bad' | 'warn',
  search: '',
  sync: null as AndroidSync | null,
  // One sync per extra chain, by chain id; `sync` is the default chain.
  extraSyncs: new Map<string, AndroidSync>(),
  scannerStop: null as (() => void) | null,
  expanded: new Set<string>(),
  // Backup form fields, kept in state so they survive re-renders (the status
  // timer and auto-lock both re-render). Passwords are cleared after use.
  exportPassword: '',
  exportPasswordConfirm: '',
  importJson: '',
  importPassword: '',
  // Folder the vault list is narrowed to; '' shows everything.
  folder: '',
};

const app = document.getElementById('app') as HTMLElement;

function loadJson<T>(key: string, fallback: T): T {
  const raw = localStorage.getItem(key);
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

function saveJson(key: string, value: unknown): void {
  localStorage.setItem(key, JSON.stringify(value));
  if (
    key === PASSKEY_STORAGE_KEY ||
    key === TOTP_STORAGE_KEY ||
    key === SYNC_CONFIG_KEY ||
    key === SYNC_DEVICES_KEY ||
    key === CUSTOM_RELAYS_KEY
  ) {
    mirrorVaultToAndroid();
  }
}

function mirrorVaultToAndroid(): void {
  const bridge = window.AndroidBridge;
  if (!bridge?.saveVaultSnapshot) return;
  bridge.saveVaultSnapshot(
    localStorage.getItem(PASSKEY_STORAGE_KEY) || '[]',
    localStorage.getItem(TOTP_STORAGE_KEY) || '[]',
    JSON.stringify({
      ...getSyncConfig(),
      deletions: loadJson(SYNC_DELETIONS_KEY, []),
      drops: loadJson(SYNC_DROPS_KEY, []),
    }),
    localStorage.getItem(SYNC_DEVICES_KEY) || 'null',
    localStorage.getItem(CUSTOM_RELAYS_KEY) || '[]'
  );
}

function mergeById<T extends { id?: string; credentialId?: string; createdAt?: number }>(
  local: T[],
  incoming: T[]
): T[] {
  const items = new Map<string, T>();
  for (const item of local) items.set(item.id || item.credentialId || uuid(), item);
  for (const item of incoming) {
    const key = item.id || item.credentialId || uuid();
    const current = items.get(key);
    if (!current || (item.createdAt || 0) >= (current.createdAt || 0)) items.set(key, item);
  }
  return Array.from(items.values());
}

function mergeNativeSnapshot(snapshotJson?: string): void {
  const bridge = window.AndroidBridge;
  if (!snapshotJson && !bridge?.loadVaultSnapshot) return;
  try {
    const snapshot = JSON.parse(snapshotJson ?? bridge!.loadVaultSnapshot!());
    const deletions = mergeDeletions(
      loadJson(SYNC_DELETIONS_KEY, []),
      snapshot.syncConfig?.deletions || []
    );
    localStorage.setItem(SYNC_DELETIONS_KEY, JSON.stringify(deletions));
    // Dropped records stay out, like deleted ones, until a chain shares them again.
    const removed = mergeDeletions(deletions, loadJson<SyncDeletion[]>(SYNC_DROPS_KEY, []));
    if (Array.isArray(snapshot.passkeys)) {
      localStorage.setItem(
        PASSKEY_STORAGE_KEY,
        JSON.stringify(mergeRecords(getPasskeys(), snapshot.passkeys, removed, 'passkey'))
      );
    }
    if (Array.isArray(snapshot.totpEntries)) {
      localStorage.setItem(
        TOTP_STORAGE_KEY,
        JSON.stringify(mergeRecords(getTotpEntries(), snapshot.totpEntries, removed, 'totp'))
      );
    }
    if (snapshot.syncConfig && !getSyncConfig().enabled) {
      localStorage.setItem(SYNC_CONFIG_KEY, JSON.stringify(snapshot.syncConfig));
    }
    if (snapshot.syncDevices && !localStorage.getItem(SYNC_DEVICES_KEY)) {
      localStorage.setItem(SYNC_DEVICES_KEY, JSON.stringify(snapshot.syncDevices));
    }
    if (Array.isArray(snapshot.customRelays) && !localStorage.getItem(CUSTOM_RELAYS_KEY)) {
      localStorage.setItem(CUSTOM_RELAYS_KEY, JSON.stringify(snapshot.customRelays));
    }
  } catch {
    // A bad native snapshot must not stop the WebView app from opening.
  }
}

/**
 * Re-key passkeys imported with a Bitwarden-encoded credential ID (issue #17).
 * Deletion records go first so the mirror to native carries both. Returns
 * whether anything changed, so callers can broadcast the repair.
 */
function repairPasskeyIds(): boolean {
  const repair = repairCredentialIds(getPasskeys());
  if (repair.deletions.length === 0) return false;
  localStorage.setItem(
    SYNC_DELETIONS_KEY,
    JSON.stringify(mergeDeletions(loadJson(SYNC_DELETIONS_KEY, []), repair.deletions))
  );
  setPasskeys(repair.passkeys);
  return true;
}

function getTotpEntries(): StoredTotpEntry[] {
  return loadJson<StoredTotpEntry[]>(TOTP_STORAGE_KEY, []);
}

function setTotpEntries(entries: StoredTotpEntry[]): void {
  saveJson(TOTP_STORAGE_KEY, entries);
}

function getPasskeys(): StoredPasskey[] {
  return loadJson<StoredPasskey[]>(PASSKEY_STORAGE_KEY, []);
}

function setPasskeys(passkeys: StoredPasskey[]): void {
  saveJson(PASSKEY_STORAGE_KEY, passkeys);
}

// Folders stay in the WebView: the native credential provider never reads them.
function getFolderState(): FolderState {
  return readFolderState(loadJson<unknown>(FOLDERS_STORAGE_KEY, null));
}

function setFolderState(folders: FolderState): void {
  saveJson(FOLDERS_STORAGE_KEY, folders);
}

/** Apply one folder edit; a refused edit leaves the folders alone and says why. */
function editFolders(edit: (folders: FolderState) => FolderState, done: string): boolean {
  try {
    setFolderState(edit(getFolderState()));
  } catch (error) {
    if (!(error instanceof FolderError)) throw error;
    setStatus(error.message, 'bad');
    return false;
  }
  setStatus(done);
  return true;
}

function getSyncConfig(): SyncConfig {
  const stored = loadJson<SyncConfig>(SYNC_CONFIG_KEY, {
    enabled: false,
    chainId: null,
    deviceId: null,
    deviceName: null,
    seedHash: null,
  });
  const config = cleanSyncConfig(stored);
  if (JSON.stringify(stored) !== JSON.stringify(config)) {
    localStorage.setItem(SYNC_CONFIG_KEY, JSON.stringify(config));
  }
  return config;
}

function setSyncConfig(config: SyncConfig): void {
  saveJson(SYNC_CONFIG_KEY, cleanSyncConfig(config));
}

function getRelays(): string[] {
  const relays = loadJson<string[]>(CUSTOM_RELAYS_KEY, DEFAULT_RELAYS);
  const cleaned = relays
    .map((relay) => relay.trim())
    .filter((relay, index, items) => relay.startsWith('wss://') && items.indexOf(relay) === index);
  return cleaned.length ? cleaned : DEFAULT_RELAYS;
}

function setRelays(raw: string): void {
  const relays = raw
    .split(/\s+/)
    .map((relay) => relay.trim())
    .filter(Boolean);
  const invalid = relays.find((relay) => !relay.startsWith('wss://'));
  if (invalid) {
    setStatus('Relays must use wss:// URLs.', 'bad');
    return;
  }
  saveJson(CUSTOM_RELAYS_KEY, relays.length ? Array.from(new Set(relays)) : DEFAULT_RELAYS);
  void bootSync().then(() => setStatus('Relays saved.'));
}

let statusTimer = 0;

function setStatus(message: string, kind: 'status' | 'bad' | 'warn' = 'status'): void {
  state.status = message;
  state.statusKind = kind;
  render();
  if (window.AndroidBridge && message) window.AndroidBridge.toast(message);
  window.clearTimeout(statusTimer);
  if (message) {
    statusTimer = window.setTimeout(
      () => {
        state.status = '';
        if (!state.scannerStop) render();
      },
      kind === 'status' ? 3000 : 6000
    );
  }
}

function escapeHtml(value: unknown): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function base64ToBytes(value: string): Uint8Array<ArrayBuffer> {
  const binary = atob(value);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  return bytesToBase64(new Uint8Array(buffer));
}

function base64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function uuid(): string {
  return crypto.randomUUID
    ? crypto.randomUUID()
    : base64Url(crypto.getRandomValues(new Uint8Array(16)));
}

function copyText(value: string): void {
  if (window.AndroidBridge) {
    window.AndroidBridge.copyText(value);
    return;
  }
  void navigator.clipboard?.writeText(value);
}

// Writes the backup to a file. On Android the native bridge opens the system
// "Save to..." dialog; elsewhere (or if the bridge is missing) it falls back to
// a normal browser download.
function saveBackupFile(suggestedName: string, content: string): void {
  if (window.AndroidBridge?.saveFile) {
    window.AndroidBridge.saveFile(suggestedName, 'application/json', content);
    return;
  }
  const blob = new Blob([content], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = suggestedName;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function backupFileName(prefix: string): string {
  const stamp = new Date().toISOString().slice(0, 10);
  return `${prefix}-${stamp}.json`;
}

async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const input = typeof data === 'string' ? new TextEncoder().encode(data) : data;
  const digest = await crypto.subtle.digest('SHA-256', new Uint8Array(input));
  return bytesToHex(new Uint8Array(digest));
}

interface RecycleEntry {
  kind: 'passkey' | 'totp';
  deletedAt: number;
  passkey?: StoredPasskey;
  totp?: StoredTotpEntry;
}

function getRecycleBin(): RecycleEntry[] {
  return loadJson<RecycleEntry[]>(RECYCLE_BIN_KEY, []);
}

function purgeRecycleBin(): void {
  const bin = getRecycleBin();
  const fresh = bin.filter((entry) => Date.now() - entry.deletedAt < RECYCLE_TTL_MS);
  if (fresh.length !== bin.length) saveJson(RECYCLE_BIN_KEY, fresh);
}

function recycleLabel(entry: RecycleEntry): string {
  if (entry.kind === 'passkey') {
    const passkey = entry.passkey;
    return `${passkey?.rpId || 'Passkey'} (${passkey?.user?.name || passkey?.user?.displayName || 'passkey'})`;
  }
  return `${entry.totp?.issuer || '2FA'} (${entry.totp?.account || 'code'})`;
}

function confirmDialog(title: string, message: string): Promise<boolean> {
  return new Promise((resolve) => {
    const overlay = document.createElement('div');
    overlay.className = 'modal-overlay';
    overlay.innerHTML = `
      <div class="modal panel stack">
        <h3>${escapeHtml(title)}</h3>
        <p class="muted">${escapeHtml(message)}</p>
        <div class="row">
          <button id="modal-cancel">Cancel</button>
          <button class="danger" id="modal-confirm">Delete</button>
        </div>
      </div>
    `;
    const close = (answer: boolean) => {
      overlay.remove();
      resolve(answer);
    };
    overlay.addEventListener('click', (event) => {
      if (event.target === overlay) close(false);
    });
    overlay.querySelector('#modal-cancel')?.addEventListener('click', () => close(false));
    overlay.querySelector('#modal-confirm')?.addEventListener('click', () => close(true));
    document.body.appendChild(overlay);
  });
}

async function requestDelete(kind: 'passkey' | 'totp', id: string): Promise<void> {
  if (kind === 'passkey') {
    const passkey = getPasskeys().find((item) => item.id === id || item.credentialId === id);
    if (!passkey) return;
    const ok = await confirmDialog(
      `Delete passkey for ${passkey.rpId}?`,
      'It moves to the recycle bin in Tools and is gone for good after 7 days. ' +
        'This deletion also syncs to your other devices. You may lose access to this account.'
    );
    if (!ok) return;
    const bin = getRecycleBin();
    bin.push({ kind: 'passkey', deletedAt: Date.now(), passkey });
    saveJson(RECYCLE_BIN_KEY, bin);
    recordDeletion('passkey', passkey.id);
    setPasskeys(getPasskeys().filter((item) => item.id !== id && item.credentialId !== id));
    setFolderState(fileRecord(getFolderState(), 'passkey', passkey.id, null));
    void broadcastAll();
    setStatus('Passkey moved to recycle bin.');
  } else {
    const totp = getTotpEntries().find((entry) => entry.id === id);
    if (!totp) return;
    const ok = await confirmDialog(
      `Delete 2FA code for ${totp.issuer || totp.account || 'this account'}?`,
      'It moves to the recycle bin in Tools and is gone for good after 7 days. ' +
        'This deletion also syncs to your other devices. You may lose access to this account.'
    );
    if (!ok) return;
    const bin = getRecycleBin();
    bin.push({ kind: 'totp', deletedAt: Date.now(), totp });
    saveJson(RECYCLE_BIN_KEY, bin);
    recordDeletion('totp', totp.id);
    setTotpEntries(getTotpEntries().filter((entry) => entry.id !== id));
    setFolderState(fileRecord(getFolderState(), 'totp', totp.id, null));
    void broadcastAll();
    setStatus('2FA code moved to recycle bin.');
  }
  render();
}

function recordDeletion(kind: SyncDeletion['kind'], id: string): void {
  saveJson(
    SYNC_DELETIONS_KEY,
    mergeDeletions(loadJson(SYNC_DELETIONS_KEY, []), [{ kind, id, deletedAt: Date.now() }])
  );
}

function restoreFromBin(index: number): void {
  const bin = getRecycleBin();
  const entry = bin[index];
  if (!entry) return;
  if (entry.kind === 'passkey' && entry.passkey) {
    setPasskeys(
      mergeById(getPasskeys(), [
        restoreRecord(entry.passkey, loadJson(SYNC_DELETIONS_KEY, []), 'passkey'),
      ])
    );
  } else if (entry.kind === 'totp' && entry.totp) {
    setTotpEntries(
      mergeById(getTotpEntries(), [
        restoreRecord(entry.totp, loadJson(SYNC_DELETIONS_KEY, []), 'totp'),
      ])
    );
  }
  bin.splice(index, 1);
  saveJson(RECYCLE_BIN_KEY, bin);
  void broadcastAll();
  setStatus('Restored from recycle bin.');
}

async function purgeFromBin(index: number): Promise<void> {
  const bin = getRecycleBin();
  const entry = bin[index];
  if (!entry) return;
  const ok = await confirmDialog(
    `Permanently delete ${recycleLabel(entry)}?`,
    'This cannot be undone.'
  );
  if (!ok) return;
  bin.splice(index, 1);
  saveJson(RECYCLE_BIN_KEY, bin);
  setStatus('Permanently deleted.');
  render();
}

async function addTotpFromUri(uri: string): Promise<void> {
  const parsed = parseOtpauth(uri);
  const entry: StoredTotpEntry = {
    id: uuid(),
    type: parsed.type,
    issuer: parsed.issuer,
    account: parsed.account,
    secretB64: bytesToBase64(parsed.secret),
    algorithm: parsed.algorithm,
    digits: parsed.digits,
    period: parsed.period,
    counter: parsed.counter,
    createdAt: Date.now(),
  };
  setTotpEntries([...getTotpEntries(), entry]);
  await broadcastAll();
  setStatus('2FA code added.');
}

async function addTotpManual(form: HTMLFormElement): Promise<void> {
  const data = new FormData(form);
  const issuer = String(data.get('issuer') || '').trim();
  const account = String(data.get('account') || '').trim();
  const key = checkSetupKey(String(data.get('secret') || ''));
  if (!issuer) {
    setStatus('Enter the service name for this code.', 'bad');
    return;
  }
  if (key.kind === 'invalid-chars') {
    setStatus(
      `Setup keys only use the letters A–Z and the digits 2–7. Check these characters: ${key.invalidChars.join(' ')}`,
      'bad'
    );
    return;
  }
  if (key.kind === 'too-short') {
    setStatus('That setup key is too short. Check that you copied all of it.', 'bad');
    return;
  }
  if (key.kind !== 'valid') {
    setStatus('Enter the setup key from the service.', 'bad');
    return;
  }
  const type = String(data.get('type') || 'totp') as 'totp' | 'hotp';
  const algorithm = String(data.get('algorithm') || 'SHA1') as TotpAlgorithm;
  const digits = Number(data.get('digits') || 6);
  const period = Number(data.get('period') || 30);
  const counter = Number(data.get('counter') || 0);
  if (!Number.isInteger(digits) || digits < 6 || digits > 10) {
    setStatus('Digits must be a whole number from 6 to 10.', 'bad');
    return;
  }
  if (!Number.isInteger(period) || period < 1) {
    setStatus('Period must be a whole number of seconds.', 'bad');
    return;
  }
  if (!Number.isSafeInteger(counter) || counter < 0) {
    setStatus('Counter must be a whole number, 0 or more.', 'bad');
    return;
  }
  const bytes = base32Decode(key.secret);

  const entry: StoredTotpEntry = {
    id: uuid(),
    type,
    issuer,
    account,
    secretB64: bytesToBase64(bytes),
    algorithm,
    digits,
    period,
    counter,
    createdAt: Date.now(),
  };
  setTotpEntries([...getTotpEntries(), entry]);
  await broadcastAll();
  form.reset();
  state.tab = 'vault';
  setStatus('2FA code added.');
}

function codeFor(entry: StoredTotpEntry): { code: string; remaining: number } {
  const code = generateTotp({
    secret: base64ToBytes(entry.secretB64),
    algorithm: entry.algorithm,
    digits: entry.digits,
    period: entry.period,
    timestamp: Date.now(),
  });
  return { code, remaining: timeRemaining(Date.now(), entry.period || 30) };
}

// HOTP codes are single-use (RFC 4226), so one is issued only on an explicit
// tap: the code for the stored counter is returned and counter + 1 is saved
// and synced (peers merge counters by max). Issued codes stay on screen for
// this session, so re-rendering or copying again consumes nothing.
const issuedHotpCodes = new Map<string, string>();

function issueHotpCode(id: string): string | null {
  const entries = getTotpEntries();
  const index = entries.findIndex((e) => e.id === id);
  const entry = entries[index];
  if (!entry || entry.type !== 'hotp') return null;
  const counter = entry.counter || 0;
  const code = generateHotp({
    secret: base64ToBytes(entry.secretB64),
    algorithm: entry.algorithm,
    digits: entry.digits,
    counter,
  });
  entries[index] = { ...entry, counter: counter + 1, lastUsed: Date.now() };
  setTotpEntries(entries);
  issuedHotpCodes.set(id, code);
  void broadcastAll();
  return code;
}

// Derives with the parameters the backup recorded (v1 always used the default).
async function deriveBackupKey(
  password: string,
  salt: Uint8Array,
  kdf: BackupKdf
): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: new Uint8Array(salt), iterations: kdf.iterations, hash: kdf.hash },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

function canBiometric(): boolean {
  try {
    return window.AndroidBridge?.canUseBiometrics?.() === true;
  } catch {
    return false;
  }
}

function canLock(): boolean {
  return canBiometric();
}

function lockVault(): void {
  if (!canLock()) {
    setStatus('Enable a screen lock on this device to use the vault lock.', 'warn');
    return;
  }
  localStorage.setItem(LOCKED_FLAG_KEY, '1');
  state.unlocked = false;
  state.status = '';
  state.search = '';
  render();
}

function touchActivity(): void {
  lastActivityAt = Date.now();
}

function autoLockMinutes(): number {
  const raw = Number(localStorage.getItem(AUTOLOCK_KEY) ?? '5');
  return Number.isFinite(raw) && raw >= 0 ? raw : 5;
}

function maybeAutoLock(): void {
  const minutes = autoLockMinutes();
  if (!minutes || !state.unlocked || !canLock()) return;
  if (Date.now() - lastActivityAt >= minutes * 60_000) lockVault();
}

function startBiometricUnlock(): void {
  window.__fenkoBiometricResult = (ok: boolean) => {
    if (!ok) {
      setStatus('Biometric unlock cancelled.', 'warn');
      render();
      return;
    }
    state.unlocked = true;
    localStorage.removeItem(LOCKED_FLAG_KEY);
    touchActivity();
    void bootSync();
    setStatus('Vault unlocked.');
    render();
  };
  window.AndroidBridge?.requestBiometricUnlock?.();
}

// Driven by the inline Backup form. A password means an encrypted export;
// blank means plain JSON. No popups — Google Play flags password dialogs.
async function exportBackup(): Promise<void> {
  const password = state.exportPassword;
  const confirm = state.exportPasswordConfirm;
  if (password && password !== confirm) {
    setStatus('Backup passwords do not match.', 'bad');
    return;
  }
  state.exportPassword = '';
  state.exportPasswordConfirm = '';
  if (password) {
    await exportEncryptedVault(password);
  } else {
    exportVault();
  }
}

// Provenance only: the reader never branches on it.
function backupApp(): BackupApp {
  return { platform: isIOSPlatform() ? 'ios' : 'android', version: __APP_VERSION__ };
}

function backupVault(): BackupVault {
  return {
    passkeys: getPasskeys(),
    totpEntries: getTotpEntries(),
    deletions: loadJson<SyncDeletion[]>(SYNC_DELETIONS_KEY, []),
    ...getFolderState(),
    syncConfig: getSyncConfig(),
    syncDevices: loadJson<SyncChain | null>(SYNC_DEVICES_KEY, null),
    customRelays: getRelays(),
  };
}

function exportVault(): void {
  const json = JSON.stringify(buildBackup(backupVault(), backupApp()), null, 2);
  copyText(json);
  saveBackupFile(backupFileName('fenko-vault-backup'), json);
  setStatus('Backup copied and saving to file…');
}

async function exportEncryptedVault(password: string): Promise<void> {
  const plaintext = JSON.stringify(buildBackup(backupVault(), backupApp()));
  const kdf = DEFAULT_BACKUP_KDF;
  const salt = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveBackupKey(password, salt, kdf);
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    new TextEncoder().encode(plaintext)
  );
  const sealed = {
    ciphertext: arrayBufferToBase64(encrypted),
    iv: bytesToBase64(iv),
    salt: bytesToBase64(salt),
    kdf,
  };
  const json = JSON.stringify(buildEnvelope(sealed, backupApp()), null, 2);
  copyText(json);
  saveBackupFile(backupFileName('fenko-vault-backup-encrypted'), json);
  setStatus('Encrypted backup copied and saving to file…');
}

async function openSealedBackup(sealed: SealedBackup, password: string): Promise<unknown> {
  const key = await deriveBackupKey(password, base64ToBytes(sealed.salt), sealed.kdf);
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: base64ToBytes(sealed.iv) },
    key,
    base64ToBytes(sealed.ciphertext)
  );
  return JSON.parse(new TextDecoder().decode(decrypted));
}

async function importVault(raw: string): Promise<void> {
  const trimmed = raw.trim();
  if (!trimmed) {
    setStatus('Paste a backup into the box first.', 'bad');
    return;
  }
  let payload: unknown;
  try {
    payload = JSON.parse(trimmed);
  } catch {
    setStatus("That doesn't look like backup JSON.", 'bad');
    return;
  }

  // v1 and v2 read; a newer format is refused before anything is written.
  let vault: BackupVault | null;
  try {
    const sealed = readEnvelope(payload);
    if (sealed) {
      const password = state.importPassword;
      if (!password) {
        setStatus('This backup is encrypted — enter its password above.', 'bad');
        return;
      }
      try {
        payload = await openSealedBackup(sealed, password);
      } catch {
        setStatus('Wrong password or corrupted backup.', 'bad');
        return;
      }
    }
    vault = readBackup(payload);
  } catch (error) {
    if (!(error instanceof UnsupportedBackupError)) throw error;
    setStatus(BACKUP_TOO_NEW_MESSAGE, 'bad');
    return;
  }
  if (!vault) {
    setStatus("That doesn't look like a Fenko Vault backup.", 'bad');
    return;
  }

  // A key type this build cannot sign with is skipped, never coerced to ES256.
  const supported = vault.passkeys.filter((entry) =>
    isSupportedAlgorithm(passkeyAlgorithm(entry as StoredPasskey))
  ) as StoredPasskey[];
  const skipped = vault.passkeys.length - supported.length;

  const passkeys = supported.map((entry) => ({
    ...entry,
    id: String(entry.id || entry.credentialId || ''),
    credentialId: String(entry.credentialId || entry.id || ''),
    rpId: String(entry.rpId || ''),
    counter: Number.isFinite(Number(entry.counter)) ? Math.max(0, Number(entry.counter)) : 0,
  }));
  const totpEntries = (vault.totpEntries as StoredTotpEntry[]).map((entry) => {
    // Normalise rather than reject. These fields are interpolated into the
    // vault markup, so they must not carry arbitrary strings — but a restore
    // that silently drops entries is data loss, and the accepted ranges have to
    // match what the app itself produces (6–10 digits, algorithm case as the
    // otpauth parser emits it), not a narrower guess.
    const type: StoredTotpEntry['type'] = entry.type === 'hotp' ? 'hotp' : 'totp';
    const algoRaw = String(entry.algorithm || 'SHA1').toUpperCase();
    const algorithm = (
      ['SHA1', 'SHA256', 'SHA512'].includes(algoRaw) ? algoRaw : 'SHA1'
    ) as TotpAlgorithm;
    const digitsRaw = Number(entry.digits);
    const digits = Number.isInteger(digitsRaw) && digitsRaw >= 6 && digitsRaw <= 10 ? digitsRaw : 6;
    const periodRaw = Number(entry.period);
    const period =
      Number.isInteger(periodRaw) && periodRaw >= 1 && periodRaw <= 86400 ? periodRaw : 30;
    const counterRaw = Number(entry.counter);
    const counter = Number.isInteger(counterRaw) && counterRaw >= 0 ? counterRaw : 0;
    return { ...entry, id: String(entry.id || ''), type, algorithm, digits, period, counter };
  });
  saveJson(
    SYNC_DELETIONS_KEY,
    mergeDeletions(loadJson(SYNC_DELETIONS_KEY, []), (vault.deletions as SyncDeletion[]) || [])
  );
  const deletions = loadJson<SyncDeletion[]>(SYNC_DELETIONS_KEY, []);
  const passkeyMap = new Map(getPasskeys().map((item) => [item.id, item]));
  const totpMap = new Map(getTotpEntries().map((item) => [item.id, item]));
  // An imported copy replaces the local one, so it is an edit made after it.
  for (const item of passkeys) {
    Object.assign(item, restoreRecord(item, deletions, 'passkey', passkeyMap.get(item.id)));
  }
  for (const item of totpEntries) {
    Object.assign(item, restoreRecord(item, deletions, 'totp', totpMap.get(item.id)));
  }
  for (const passkey of passkeys) passkeyMap.set(passkey.id || passkey.credentialId, passkey);
  for (const entry of totpEntries) totpMap.set(entry.id, entry);
  setPasskeys(Array.from(passkeyMap.values()));
  repairPasskeyIds();
  setTotpEntries(Array.from(totpMap.values()));
  // Every imported record was restored above, so it goes back to its folder.
  // A v1 backup has no folders, so its records stay at the root.
  const imported = new Set([
    ...passkeys.map((entry) => `passkey:${entry.id}`),
    ...totpEntries.map((entry) => `totp:${entry.id}`),
  ]);
  setFolderState(
    restoreFolders(getFolderState(), readFolderState(vault), (kind, id) =>
      imported.has(`${kind}:${id}`)
    )
  );
  if (vault.syncConfig) setSyncConfig(vault.syncConfig as SyncConfig);
  if (vault.syncDevices) saveJson(SYNC_DEVICES_KEY, vault.syncDevices);
  if (Array.isArray(vault.customRelays)) saveJson(CUSTOM_RELAYS_KEY, vault.customRelays);
  // The vault is already saved and mirrored to native above. Sync is a
  // best-effort side effect — a relay or connection error must not make a
  // successful import report as a failure.
  try {
    await bootSync();
    await broadcastAll();
  } catch (error) {
    console.warn('Post-import sync failed (import still succeeded)', error);
  }
  state.importJson = '';
  state.importPassword = '';
  const summary = `Imported ${passkeys.length} passkeys and ${totpEntries.length} 2FA codes.`;
  const note = skipped
    ? ` Skipped ${skipped} passkey${skipped === 1 ? '' : 's'} with a key type this version cannot use.`
    : '';
  setStatus(summary + note, skipped ? 'warn' : 'status');
}

const NEWER_SYNC_STATE =
  'Sync settings were saved by a newer version of Fenko Vault. Update this app to use sync v5.';

// Sync v5 state stays in the WebView, like folders: the native side never reads it.
function saveSyncState(syncState: SyncStateV5, key = SYNC_STATE_KEY): void {
  if (!canWriteOver(loadJson<unknown>(key, null))) {
    throw new Error(NEWER_SYNC_STATE);
  }
  localStorage.setItem(key, JSON.stringify(syncState));
}

/** The vault as a v5 snapshot carries it. */
function vaultContents(): VaultContentsV5 {
  return {
    passkeys: getPasskeys(),
    totpEntries: getTotpEntries(),
    deletions: loadJson<SyncDeletion[]>(SYNC_DELETIONS_KEY, []),
    folders: getFolderState(),
  };
}

// ── Chains: the default one in sync_config, and extra ones beside it ──

function extraChains(config = getSyncConfig()): ExtraChainConfig[] {
  const seeds = new Map((config.chains || []).map((chain) => [chain.chainId, chain.seedHash]));
  return readExtraChains(config.chains)
    .filter((chain) => typeof seeds.get(chain.chainId) === 'string')
    .map((chain) => ({ ...chain, seedHash: seeds.get(chain.chainId)! }));
}

/** The chains this device is on. A single-chain config reads as the default alone. */
function currentChains(config = getSyncConfig()): ChainSet {
  const defaultId = config.enabled && config.chainId ? config.chainId : null;
  return chainSet(defaultId, extraChains(config));
}

function getShares(): ShareState {
  return readShares(loadJson<unknown>(SHARES_STORAGE_KEY, null));
}

function setShares(shares: ShareState): void {
  localStorage.setItem(SHARES_STORAGE_KEY, JSON.stringify(shares));
}

/** What `chainId` carries, and the share state that goes with it. */
function scopeFor(chainId: string) {
  return scopeOutgoing(vaultContents(), getShares(), currentChains(), chainId);
}

/** The v5 snapshot `chainId` carries; records the unshares it publishes. */
function chainContents(chainId: string, chains: ChainSet): VaultContentsV5 {
  const out = scopeOutgoing(vaultContents(), getShares(), chains, chainId);
  setShares(out.shares);
  return out.contents as VaultContentsV5;
}

/** Merge a snapshot from `chainId`, within what that chain may change here. */
function mergeChain(
  chainId: string,
  chains: ChainSet,
  remote: VaultContentsV5,
  order?: RecordOrder
): void {
  const local = {
    passkeys: getPasskeys(),
    totpEntries: getTotpEntries(),
    folders: getFolderState(),
  };
  const scoped = scopeIncoming(local, remote, getShares(), chains, chainId);
  setShares(scoped.shares);

  // Records shared again leave the drop list; records unshared everywhere join it.
  const now = Date.now();
  const accepted = new Set([
    ...scoped.passkeys.map((record) => `passkey:${record.id}`),
    ...scoped.totpEntries.map((record) => `totp:${record.id}`),
  ]);
  const drops = loadJson<SyncDeletion[]>(SYNC_DROPS_KEY, []).filter(
    (drop) => !accepted.has(`${drop.kind}:${drop.id}`)
  );
  for (const item of scoped.drop) {
    drops.push({ kind: item.kind, id: item.id, deletedAt: now });
  }
  localStorage.setItem(SYNC_DROPS_KEY, JSON.stringify(mergeDeletions([], drops)));

  const deletions = mergeDeletions(
    loadJson<SyncDeletion[]>(SYNC_DELETIONS_KEY, []),
    scoped.deletions
  );
  localStorage.setItem(SYNC_DELETIONS_KEY, JSON.stringify(deletions));
  const dropped = new Set(scoped.drop.map((item) => `${item.kind}:${item.id}`));
  const keep = (kind: string) => (record: { id: string }) => !dropped.has(`${kind}:${record.id}`);
  setTotpEntries(
    mergeRecords(
      getTotpEntries(),
      scoped.totpEntries as StoredTotpEntry[],
      deletions,
      'totp',
      order
    ).filter(keep('totp'))
  );
  setPasskeys(
    mergeRecords(
      getPasskeys(),
      scoped.passkeys as StoredPasskey[],
      deletions,
      'passkey',
      order
    ).filter(keep('passkey'))
  );
  if (scoped.folders.folders.length > 0 || scoped.folders.memberships.length > 0) {
    setFolderState(mergeFolderState(getFolderState(), scoped.folders));
  }
}

/** Every running sync, the default chain first. */
function allSyncs(): AndroidSync[] {
  return [state.sync, ...state.extraSyncs.values()].filter((sync): sync is AndroidSync => !!sync);
}

/** Publish a local change on every chain; each carries only its own scope. */
async function broadcastAll(): Promise<void> {
  await Promise.all(allSyncs().map((sync) => sync.broadcastUpdate()));
}

// Other devices this one has heard on v4, by v4 device id.
function knownV4Devices(config: SyncConfig): string[] {
  const chain = loadJson<SyncChain | null>(SYNC_DEVICES_KEY, null);
  return (chain?.devices || [])
    .filter((device) => device.id !== config.deviceId && !device.isThisDevice)
    .map((device) => device.id);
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

class AndroidSync {
  private ws: WebSocket | null = null;
  private relayIndex = 0;
  private encryptionKey: CryptoKey | null = null;
  private nostrPrivateKey: Uint8Array | null = null;
  private nostrPublicKey: string | null = null;
  private sequence = 0;
  private stopped = false;
  private reconnectTimer: number | null = null;
  private heartbeatTimer: number | null = null;
  private incoming = Promise.resolve();
  private pending = new Map<string, Outgoing>();
  private sendTimer: number | null = null;
  private sending = false;
  private deliveries = new Map<string, { msg: Outgoing; batch: Delivery<NostrEvent> }>();
  private chunks = new ChunkCollector();
  private preparing = Promise.resolve();
  private lastSend = 0;
  private processed = new Set<string>();
  // Sync v5; null when a newer build owns the stored state. v4 runs as the bridge.
  private session: SyncSessionV5 | null = null;
  private subId = '';
  private v5SubId = '';
  private v5Filters = '';
  // Local relay health and sync journal; nothing in it leaves the device.
  private monitor: SyncMonitor | null = null;
  private relayUrl = '';
  public connected = false;
  public lastError = '';

  /** The default chain runs the v4 bridge and keeps the original storage keys; an extra chain does neither. */
  constructor(
    private config: SyncConfig,
    private role = ChainRole.Default
  ) {}

  get chainId(): string | null {
    return this.config.chainId;
  }

  private extraId(): string | undefined {
    return this.role === ChainRole.Default ? undefined : this.config.chainId || undefined;
  }

  private journalKey(): string {
    const extra = this.extraId();
    return extra ? `${SYNC_JOURNAL_KEY}:${extra}` : SYNC_JOURNAL_KEY;
  }

  // The chains this device is on, with this one as the default when it is.
  private chains(): ChainSet {
    if (this.role !== ChainRole.Default) return currentChains();
    return chainSet(this.config.chainId, extraChains());
  }

  // v4 devices heard on this chain; none on an extra chain, which never runs v4.
  private v4Devices(): string[] {
    return this.role === ChainRole.Default ? knownV4Devices(this.config) : [];
  }

  async start(): Promise<void> {
    this.stopped = false;
    if (
      !this.config.enabled ||
      !this.config.chainId ||
      !this.config.deviceId ||
      !this.config.seedHash
    )
      return;
    const journalKey = this.journalKey();
    this.monitor = SyncMonitor.load(loadJson<unknown>(journalKey, null), this.config.chainId, {
      save: (record) => saveJson(journalKey, record),
    });
    this.session = await this.openSession();
    // A bridge that ended with its v4 snapshots still on relays needs the keys
    // once more to replace them. Extra chains never run v4.
    const session = this.session;
    const v4 = !session || session.bridging || session.needsWipe;
    if (this.role === ChainRole.Default && v4) await this.deriveKeys();
    if (session && !session.bridging) await this.stopBridge();
    this.connect();
  }

  /**
   * Open v5 for this chain. An app updated from an older build migrates
   * here: its sync config stays as it is, device keys are generated once,
   * and the v4 bridge starts on. A record saved by a newer build is left
   * untouched, and this app keeps to v4 as older builds do.
   */
  private async openSession(): Promise<SyncSessionV5 | null> {
    const chainId = this.config.chainId!;
    const seedHash = this.config.seedHash!;
    const key = syncStateKey(this.extraId());
    const stored = readSyncState(loadJson<unknown>(key, null), chainId);
    if (stored.kind === 'newer') {
      this.lastError = NEWER_SYNC_STATE;
      return null;
    }
    // A missing record on an extra chain starts without the v4 bridge.
    const origin = this.role === ChainRole.Default ? ChainOrigin.Existing : ChainOrigin.Created;
    const syncState =
      stored.kind === 'ready' ? stored.state : await createSyncState(seedHash, chainId, origin);
    const session = await SyncSessionV5.open(
      this.host(),
      seedHash,
      syncState,
      this.config.deviceName || undefined,
      deviceTypeLabel()
    );
    await session.checkBridge(this.v4Devices());
    return session;
  }

  private host(): SessionHostV5 {
    const chainId = this.config.chainId!;
    const key = syncStateKey(this.extraId());
    return {
      snapshot: async () => chainContents(chainId, this.chains()),
      merge: async (remote, from, order) => this.mergeIn(remote, from, order),
      save: async (syncState) => saveSyncState(syncState, key),
      send: (key, frames, published) => {
        const monitor = this.monitor;
        const onAcked = published
          ? async () => monitor?.published(snapshotCounts(published))
          : undefined;
        return this.queueFrames({ type: key, frames, onAcked });
      },
      bridgeEnded: () => this.stopBridge(),
      log: () => {},
      note: (note) => this.monitor?.note(note),
    };
  }

  /**
   * The v4 bridge ended: close the v4 subscription, drop queued v4 messages,
   * replace this device's retained v4 snapshots, then drop the v4 keys.
   */
  private async stopBridge(): Promise<void> {
    if (this.subId && this.ws?.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(['CLOSE', this.subId]));
    }
    this.subId = '';
    for (const [key, item] of [...this.pending]) {
      if (!isFrames(item)) {
        this.pending.delete(key);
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
    if (!keys) return;
    try {
      await this.wipeV4(keys);
    } catch (error) {
      this.lastError = String(error);
    } finally {
      keys.nostrPrivateKey.fill(0);
    }
  }

  // Retained v4 snapshots hold the vault under keys anyone with the seed derives.
  private async wipeV4(keys: SyncKeys): Promise<void> {
    const session = this.session;
    if (!session?.needsWipe) return;
    const frames = await wipeFramesV4(keys, this.config.chainId!, this.config.deviceId!, {
      passkeys: getPasskeys(),
      totpEntries: getTotpEntries(),
      deletions: loadJson<SyncDeletion[]>(SYNC_DELETIONS_KEY, []),
    });
    await this.queueFrames({ type: 'v4-wipe', frames, onAcked: () => session.markWiped() });
  }

  // v4 runs once v5 has settled, which decides whether the bridge stays.
  private v4Live(): boolean {
    if (!this.encryptionKey) return false;
    return !this.session || (this.session.settled && this.session.bridging);
  }

  // The app holds one relay at a time, so its end of stored events settles v5.
  private async settleV5(): Promise<void> {
    const session = this.session;
    if (!session || session.settled) return;
    await session.settle();
    if (!this.v4Live()) return;
    this.subscribe();
    await this.announce();
    await this.broadcastUpdate();
    await this.requestV4();
  }

  private subscribeV5(): void {
    if (!this.ws || !this.session) return;
    const filters = this.session.filters();
    this.v5Filters = JSON.stringify(filters);
    this.v5SubId = this.v5SubId || `v5_${uuid().slice(0, 8)}`;
    this.ws.send(JSON.stringify(['REQ', this.v5SubId, ...filters]));
  }

  // Heartbeat upkeep: bridge expiry, tag rotation, retained events, digest.
  private async upkeepV5(): Promise<void> {
    const session = this.session;
    if (!session) return;
    if (session.bridging) await session.checkBridge(this.v4Devices());
    if (JSON.stringify(session.filters()) !== this.v5Filters) this.subscribeV5();
    await session.tick();
  }

  private async queueFrames(item: QueuedFrames): Promise<void> {
    // Serialized with v4 preparation so an older snapshot cannot land last.
    const task = this.preparing.then(() => {
      this.pending.set(item.type, item);
      this.deliveries.delete(item.type);
    });
    this.preparing = task.catch(() => {});
    await task;
    await this.flushMessages();
  }

  /** The chain's v4 relay key while the bridge runs, for relay allowlists. */
  v4RelayKey(): string | null {
    return this.nostrPublicKey;
  }

  async act(action: SyncAction, deviceId = ''): Promise<void> {
    if (!this.session) throw new Error('Sync is not running.');
    await this.session.act(action, deviceId);
  }

  /** Relay health, peers, alerts and journal; null once stopped. */
  report(): MonitorReport | null {
    return this.monitor?.report() ?? null;
  }

  dismissAlerts(): void {
    this.monitor?.dismiss();
  }

  stop(): void {
    this.stopped = true;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
    }
    if (this.sendTimer) {
      clearTimeout(this.sendTimer);
    }
    if (this.heartbeatTimer) {
      clearInterval(this.heartbeatTimer);
    }
    this.reconnectTimer = null;
    this.sendTimer = null;
    this.heartbeatTimer = null;
    this.pending.clear();
    this.deliveries.clear();
    this.chunks.clear();
    this.session?.close();
    this.session = null;
    this.monitor = null;
    this.ws?.close();
    this.ws = null;
    this.connected = false;
  }

  private async deriveKeys(): Promise<void> {
    const keys = await deriveSyncKeys(this.config.seedHash || '', this.config.chainId!);
    this.encryptionKey = keys.encryptionKey;
    this.nostrPrivateKey = keys.nostrPrivateKey;
    this.nostrPublicKey = keys.nostrPublicKey;
  }

  private connect(): void {
    const relays = getRelays();
    if (this.stopped) {
      return;
    }
    const relay = relays[this.relayIndex % relays.length];
    this.relayUrl = relay;
    this.ws = new WebSocket(relay);
    this.monitor?.relayState(relay, RelayState.Connecting);
    this.ws.onopen = () => {
      this.connected = true;
      this.monitor?.relayState(relay, RelayState.Open);
      this.lastError = '';
      if (this.v4Live()) {
        this.subscribe();
        void this.announce();
      }
      this.subscribeV5();
      void this.session?.start().catch((error) => (this.lastError = String(error)));
      void this.broadcastUpdate();
      void this.requestSync();
      if (!this.heartbeatTimer) {
        this.heartbeatTimer = window.setInterval(() => {
          void this.upkeepV5().catch((error) => (this.lastError = String(error)));
          void this.broadcastUpdate();
          void this.requestSync();
        }, SYNC_HEARTBEAT_MS);
      }
      render();
    };
    this.ws.onmessage = (event) => {
      this.incoming = this.incoming
        .then(() => this.handleRelayMessage(String(event.data)))
        .catch((error) => {
          this.lastError = String(error);
        });
    };
    this.ws.onerror = () => {
      this.lastError = `Relay error: ${relay}`;
      render();
    };
    this.ws.onclose = () => {
      this.connected = false;
      this.monitor?.relayState(relay, RelayState.Closed);
      render();
      if (!this.stopped && getSyncConfig().enabled) {
        this.relayIndex = (this.relayIndex + 1) % getRelays().length;
        this.reconnectTimer = window.setTimeout(() => this.connect(), SYNC_RECONNECT_MS);
      }
    };
  }

  private subscribe(): void {
    if (!this.ws || !this.config.chainId) return;
    this.subId = `android_${this.config.chainId.slice(0, 8)}_${Date.now()}`;
    const filters = chainFilters(this.config.chainId, this.nostrPublicKey!);
    this.ws.send(JSON.stringify(['REQ', this.subId, ...filters]));
  }

  private message(type: SyncMessage['type'], payload: SyncMessagePayload): SyncMessage {
    const sender = {
      chainId: this.config.chainId!,
      deviceId: this.config.deviceId!,
      deviceName: this.config.deviceName || undefined,
      deviceType: deviceTypeLabel(),
    };
    const msg = buildSyncMessage(sender, type, payload, ++this.sequence);
    // Tells bridge peers this device runs v5, so their bridge can end.
    return this.session ? { ...msg, v5: true } : msg;
  }

  async announce(): Promise<void> {
    await this.broadcast(this.message('announce', { action: 'online' }));
  }

  async requestSync(): Promise<void> {
    await this.session?.request().catch((error) => (this.lastError = String(error)));
    await this.requestV4();
  }

  private async requestV4(): Promise<void> {
    if (!this.v4Live()) return;
    await this.broadcast(this.message('request', { action: 'sync', requestId: uuid() }));
  }

  async broadcastUpdate(): Promise<void> {
    if (!this.connected) return;
    await this.session?.share().catch((error) => (this.lastError = String(error)));
    if (!this.v4Live()) return;
    const bundle = await this.createBundle();
    await this.broadcast(this.message('update', { bundle }));
  }

  private async broadcast(msg: SyncMessage): Promise<void> {
    // Serialize preparation so encryption cannot enqueue an older snapshot last.
    const task = this.preparing.then(async () => {
      const current = this.pending.get(msg.type);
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
      this.pending.set(msg.type, msg);
      this.deliveries.delete(msg.type);
    });
    this.preparing = task.catch(() => {});
    await task;
    await this.flushMessages();
  }

  private async flushMessages(): Promise<void> {
    if (this.stopped || !this.ws || this.ws.readyState !== WebSocket.OPEN || this.sending) {
      return;
    }
    const eligible = [...this.pending.values()].filter((msg) => {
      const batch = this.deliveries.get(msg.type)?.batch;
      if (batch?.exhausted) {
        this.lastError = 'Sync was not acknowledged. Check relays and press Sync now to retry.';
        return false;
      }
      return !batch || batch.delay === 0;
    });
    const msg = eligible[0];
    if (!msg || Date.now() - this.lastSend < SYNC_SEND_INTERVAL_MS) {
      render();
      this.scheduleSend();
      return;
    }
    this.sending = true;
    try {
      let delivery = this.deliveries.get(msg.type);
      if (!delivery) {
        const frames = isFrames(msg) ? msg.frames : await this.v4Frames(msg);
        // A newer snapshot may have arrived during signing.
        if (this.pending.get(msg.type) !== msg) {
          return;
        }
        delivery = { msg, batch: new Delivery(frames) };
        this.deliveries.set(msg.type, delivery);
      }
      this.lastSend = Date.now();
      for (const event of delivery.batch.take()) {
        const frame = JSON.stringify(['EVENT', event]);
        this.ws!.send(frame);
        this.monitor?.relaySent(this.relayUrl, event.id);
      }
    } catch (error) {
      this.lastError = String(error);
      // Encoding/size failures need an explicit retry, not a tight timer loop.
      this.pending.delete(msg.type);
      this.deliveries.delete(msg.type);
    } finally {
      this.sending = false;
      render();
      this.scheduleSend();
    }
  }

  private scheduleSend(): void {
    if (this.sendTimer || this.stopped) {
      return;
    }
    const delays = [...this.pending.keys()].flatMap((type) => {
      const batch = this.deliveries.get(type)?.batch;
      return batch?.exhausted ? [] : [batch?.delay || 0];
    });
    if (delays.length === 0) {
      return;
    }
    this.sendTimer = window.setTimeout(
      () => {
        this.sendTimer = null;
        void this.flushMessages();
      },
      Math.max(0, SYNC_SEND_INTERVAL_MS - (Date.now() - this.lastSend), Math.min(...delays))
    );
  }

  private async v4Frames(msg: SyncMessage): Promise<NostrEvent[]> {
    const encrypted = await this.encryptMessage(msg);
    const frames = [];
    for (const [index, content] of splitMessage(encrypted).entries()) {
      const event = await this.createEvent(content, msg.type, index);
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
    void this.flushMessages();
  }

  private async createEvent(content: string, type?: SyncMessage['type'], part = 0) {
    if (!this.nostrPrivateKey || !this.nostrPublicKey) throw new Error('Sync keys are not ready');
    const keys = { nostrPrivateKey: this.nostrPrivateKey, nostrPublicKey: this.nostrPublicKey };
    return signSyncEvent(keys, this.config.chainId!, this.config.deviceId!, content, type, part);
  }

  private async encryptMessage(msg: SyncMessage): Promise<string> {
    if (!this.encryptionKey) throw new Error('Encryption key is not ready');
    return sealMessage(this.encryptionKey, msg);
  }

  private async decryptMessage(encrypted: string): Promise<SyncMessage | null> {
    if (!this.encryptionKey) return null;
    return openMessage(this.encryptionKey, encrypted);
  }

  private async createBundle(): Promise<EncryptedPasskeyBundle> {
    if (!this.encryptionKey) throw new Error('Encryption key is not ready');
    // The bridge carries what the default chain carries, never a key type
    // older builds cannot use.
    const contents = chainContents(this.config.chainId!, this.chains());
    return sealBundle(this.encryptionKey, this.config.deviceId!, {
      passkeys: bridgePasskeys(contents.passkeys as StoredPasskey[]),
      totpEntries: contents.totpEntries as StoredTotpEntry[],
      deletions: contents.deletions,
    });
  }

  private async decryptBundle(bundle: EncryptedPasskeyBundle): Promise<{
    passkeys: StoredPasskey[];
    totpEntries: StoredTotpEntry[];
    deletions: SyncDeletion[];
  }> {
    if (!this.encryptionKey) throw new Error('Encryption key is not ready');
    return openBundle<StoredPasskey, StoredTotpEntry>(this.encryptionKey, bundle);
  }

  private async handleRelayMessage(raw: string): Promise<void> {
    const parsed = JSON.parse(raw);
    if (parsed[0] === 'OK') {
      this.monitor?.relayAck(this.relayUrl, String(parsed[1]), parsed[2] === true, parsed[3]);
      if (parsed[2] !== true) {
        this.lastError = String(parsed[3] || 'Relay rejected update');
        return;
      }
      for (const [type, delivery] of this.deliveries) {
        if (!delivery.batch.acknowledge(parsed[1]) || !delivery.batch.complete) {
          continue;
        }
        this.deliveries.delete(type);
        if (this.pending.get(type) === delivery.msg) {
          this.pending.delete(type);
          if (![...this.deliveries.values()].some(({ batch }) => batch.exhausted)) {
            this.lastError = '';
          }
          if (isFrames(delivery.msg)) await delivery.msg.onAcked?.();
        }
      }
      return;
    }
    if (parsed[0] === 'EOSE' && String(parsed[1]).startsWith('parts_')) {
      this.ws?.send(JSON.stringify(['CLOSE', parsed[1]]));
    }
    if (parsed[0] === 'EOSE' && this.v5SubId && parsed[1] === this.v5SubId) {
      await this.settleV5();
      render();
    }
    if (parsed[0] !== 'EVENT' || !parsed[2]) return;
    const event: NostrEvent = parsed[2];
    if (this.session && isEventV5(event)) {
      for (const request of await this.session.receive(event)) {
        this.ws?.send(request);
      }
      render();
      return;
    }
    if (!this.v4Live()) return; // The v4 bridge is off, or waits for v5 to settle
    if (!event.id || this.processed.has(event.id)) return;
    if (!(await verifySyncEvent(event, this.nostrPublicKey!))) return;
    const read = await readSyncEvent(event, this.encryptionKey!, this.chunks, {
      chainId: this.config.chainId!,
      deviceId: this.config.deviceId!,
    });
    if (read.kind === 'partial') {
      for (const request of read.requests) {
        this.ws?.send(request);
      }
      return;
    }
    if (read.kind !== 'message') return;

    // Mobile answers requests and merges snapshots; presence needs no reply.
    await dispatchMessage(read.msg, {
      device: (msg) => this.mergeDevice(msg),
      request: async (msg) =>
        this.broadcast(
          this.message('response', {
            requestId: msg.payload.requestId,
            bundle: await this.createBundle(),
          })
        ),
      bundle: async (msg, sealed) => {
        const bundle = await this.decryptBundle(sealed);
        this.mergeVault(bundle.passkeys, bundle.totpEntries, msg.deviceId, bundle.deletions);
      },
    });
    this.processed.add(event.id);
    if (this.processed.size > MAX_SYNC_EVENTS) {
      this.processed.delete(this.processed.values().next().value!);
    }
    render();
  }

  private async mergeDevice(msg: SyncMessage): Promise<void> {
    const chain = loadJson<SyncChain | null>(SYNC_DEVICES_KEY, null);
    if (!chain) return;
    const devices = [...chain.devices];
    const index = devices.findIndex((device) => device.id === msg.deviceId);
    const next: SyncDevice = {
      id: msg.deviceId,
      name: msg.deviceName || `Device ${msg.deviceId.slice(0, 8)}`,
      deviceType: msg.deviceType || 'Unknown',
      publicKey: '',
      createdAt: index >= 0 ? devices[index].createdAt : msg.timestamp,
      lastSeen: msg.timestamp,
      isThisDevice: false,
    };
    if (index >= 0) devices[index] = { ...devices[index], ...next };
    else devices.push(next);
    saveJson(SYNC_DEVICES_KEY, { ...chain, devices });
    if (this.session && msg.deviceId !== this.config.deviceId) {
      await this.session.noteV4Device(msg.deviceId, msg.v5 === true, this.v4Devices());
    }
  }

  private mergeVault(
    passkeys: StoredPasskey[],
    totpEntries: StoredTotpEntry[],
    sourceDeviceId: string,
    remoteDeletions: SyncDeletion[] = []
  ): void {
    const remote = {
      passkeys,
      totpEntries,
      deletions: remoteDeletions,
      folders: { folders: [], memberships: [] },
    };
    this.mergeIn(remote, sourceDeviceId);
  }

  // Everything this chain sends goes through its scope; bridged collections then move on.
  private mergeIn(remote: VaultContentsV5, sourceDeviceId: string, order?: RecordOrder): void {
    void sourceDeviceId;
    mergeChain(this.config.chainId!, this.chains(), remote, order);
    // A peer on an older build can still send Bitwarden-encoded IDs.
    const repaired = repairPasskeyIds();
    for (const sync of allSyncs()) {
      if (sync !== this || repaired) void sync.broadcastUpdate();
    }
  }
}

// The phrase from the most recent chain creation, held in memory only so it
// can be shown once for the user to save. Never persisted.
let pendingMnemonic: string | null = null;

// New chains get 24 words; 12 stays selectable. Joining accepts either.
const DEFAULT_WORD_COUNT = 24;
const WORD_COUNTS = [24, 12];

function isIOSPlatform(): boolean {
  const ua = navigator.userAgent || '';
  return (
    /iPhone|iPad|iPod/i.test(ua) ||
    (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1)
  );
}

function defaultDeviceName(): string {
  return isIOSPlatform() ? 'iPhone' : 'Android phone';
}

function deviceTypeLabel(): string {
  return isIOSPlatform() ? 'Mobile (iOS)' : 'Mobile (Android)';
}

async function createSyncChain(form: HTMLFormElement): Promise<void> {
  if (getSyncConfig().enabled) {
    setStatus('You are already in a sync chain. Leave it before creating a new one.', 'bad');
    return;
  }
  const data = new FormData(form);
  const deviceName = String(data.get('deviceName') || defaultDeviceName()).trim();
  const requested = Number(data.get('wordCount'));
  const mnemonic = await generateMnemonic(
    WORD_COUNTS.includes(requested) ? requested : DEFAULT_WORD_COUNT
  );
  await configureSync(deviceName, mnemonic, true);
  pendingMnemonic = mnemonic;
  copyText(mnemonic);
  setStatus('Sync chain created. Save your recovery phrase below.');
  render();
}

async function joinSyncChain(form: HTMLFormElement): Promise<void> {
  if (getSyncConfig().enabled) {
    setStatus('You are already in a sync chain. Leave it before joining another.', 'bad');
    return;
  }
  const data = new FormData(form);
  const deviceName = String(data.get('deviceName') || defaultDeviceName()).trim();
  const mnemonic = String(data.get('mnemonic') || '')
    .trim()
    .toLowerCase();
  if (!validateMnemonic(mnemonic)) {
    setStatus('Recovery phrase is invalid.', 'bad');
    return;
  }
  await configureSync(deviceName, mnemonic, false);
  await state.sync?.requestSync();
  setStatus('Joined sync chain.');
  render();
}

async function configureSync(
  deviceName: string,
  mnemonic: string,
  created: boolean
): Promise<void> {
  const seedBytes = mnemonicToBytes(mnemonic);
  const keypair = await deriveEd25519Keypair(seedBytes);
  const seedHash = await sha256Hex(seedBytes);
  const chainId = seedHash.slice(0, 32);
  const deviceId = uuid();
  const publicKey = bytesToHex(keypair.publicKey);
  const device: SyncDevice = {
    id: deviceId,
    name: deviceName,
    deviceType: deviceTypeLabel(),
    publicKey,
    createdAt: Date.now(),
    lastSeen: Date.now(),
    isThisDevice: true,
  };
  const chain: SyncChain = {
    id: chainId,
    createdAt: Date.now(),
    seedHash,
    devices: [device],
  };
  const config: SyncConfig = {
    enabled: true,
    chainId,
    deviceId,
    deviceName,
    seedHash,
  };
  setSyncConfig(config);
  saveJson(SYNC_DEVICES_KEY, chain);
  // A chain made here speaks v5 only. A joined one may predate v5: its
  // bridge stays pending until v5 settles and shows whether a peer needs it.
  localStorage.removeItem(SYNC_STATE_KEY);
  const origin = created ? ChainOrigin.Created : ChainOrigin.Joined;
  saveSyncState(await createSyncState(seedHash, chainId, origin));
  await bootSync();
  if (created) await broadcastAll();
}

async function bootSync(): Promise<void> {
  state.sync?.stop();
  state.sync = null;
  state.extraSyncs.forEach((sync) => sync.stop());
  state.extraSyncs.clear();
  const config = getSyncConfig();
  if (config.enabled) {
    state.sync = new AndroidSync(config);
    await state.sync.start();
  }
  for (const extra of extraChains(config)) {
    const sync = new AndroidSync(
      { enabled: true, ...extra, chainId: extra.chainId, deviceName: extra.deviceName },
      ChainRole.Extra
    );
    state.extraSyncs.set(extra.chainId, sync);
    await sync.start();
  }
}

/**
 * Create or join a chain beside the default one. It carries nothing until a
 * collection is bound to it, and never runs the v4 bridge.
 */
async function addExtraChain(form: HTMLFormElement, origin: ChainOrigin): Promise<void> {
  const config = getSyncConfig();
  if (!config.enabled || !config.chainId) {
    setStatus('Set up sync first.', 'bad');
    return;
  }
  const data = new FormData(form);
  const label = String(data.get('label') || '')
    .trim()
    .slice(0, 64);
  let mnemonic = String(data.get('mnemonic') || '')
    .trim()
    .toLowerCase();
  if (origin === ChainOrigin.Created) {
    mnemonic = await generateMnemonic(DEFAULT_WORD_COUNT);
  } else if (!validateMnemonic(mnemonic)) {
    setStatus('Recovery phrase is invalid.', 'bad');
    return;
  }
  const seedHash = await sha256Hex(mnemonicToBytes(mnemonic));
  const chainId = seedHash.slice(0, 32);
  if (currentChains(config).ids.includes(chainId)) {
    setStatus('This device is already on that chain.', 'bad');
    return;
  }
  const extra: ExtraChainConfig = {
    chainId,
    deviceId: uuid(),
    deviceName: config.deviceName || defaultDeviceName(),
    label,
    createdAt: Date.now(),
    seedHash,
  };
  // No v4 bridge on an extra chain, whether created or joined.
  saveSyncState(
    await createSyncState(seedHash, chainId, ChainOrigin.Created),
    syncStateKey(chainId)
  );
  setSyncConfig({ ...config, chains: [...(config.chains || []), extra] });
  await bootSync();
  if (origin === ChainOrigin.Created) {
    pendingMnemonic = mnemonic;
    copyText(mnemonic);
    setStatus('Chain created. Save its recovery phrase below.');
  } else {
    setStatus('Joined chain.');
  }
  render();
}

/** Leave an extra chain. What it brought stays; its collections stay off every chain. */
async function leaveExtraChain(chainId: string): Promise<void> {
  const config = getSyncConfig();
  const message =
    'This device stops syncing with this chain. Passkeys it already received stay here, and devices on that chain keep their copies.';
  if (!(await confirmDialog('Leave this chain?', message))) return;
  state.extraSyncs.get(chainId)?.stop();
  state.extraSyncs.delete(chainId);
  setSyncConfig({
    ...config,
    chains: (config.chains || []).filter((chain) => chain.chainId !== chainId),
  });
  setShares(forgetChain(getShares(), chainId));
  localStorage.removeItem(syncStateKey(chainId));
  localStorage.removeItem(`${SYNC_JOURNAL_KEY}:${chainId}`);
  setStatus('Left the chain.');
  render();
}

async function bindChain(folderId: string, chainId: string, bound: boolean, name: string) {
  if (!bound) {
    const message = `Devices on ${name} remove these entries unless another chain they are on carries them. A device that already received a passkey keeps a working copy until that passkey is re-registered at its site.`;
    if (!(await confirmDialog('Take this collection off the chain?', message))) {
      render();
      return;
    }
  }
  setShares(bindCollection(getShares(), folderId, chainId, bound, currentChains()));
  void broadcastAll();
  setStatus(bound ? 'Collection added to the chain.' : 'Collection taken off the chain.');
}

function leaveSync(): void {
  if (extraChains().length > 0) {
    setStatus('Leave the other sync chains first.', 'bad');
    return;
  }
  state.sync?.stop();
  state.sync = null;
  // On no chain now: bindings name chains this device left.
  localStorage.removeItem(SHARES_STORAGE_KEY);
  setSyncConfig({
    enabled: false,
    chainId: null,
    deviceId: null,
    deviceName: null,
    seedHash: null,
  });
  localStorage.removeItem(SYNC_DEVICES_KEY);
  localStorage.removeItem(SYNC_STATE_KEY);
  localStorage.removeItem(SYNC_JOURNAL_KEY);
  pendingMnemonic = null;
  setStatus('Sync disabled.');
  render();
}

async function startScanner(): Promise<void> {
  if (!jsQR) {
    setStatus('QR scanner is missing.', 'bad');
    return;
  }
  const video = document.getElementById('qr-video') as HTMLVideoElement | null;
  const canvas = document.getElementById('qr-canvas') as HTMLCanvasElement | null;
  if (!video || !canvas) return;
  let stream: MediaStream | null = null;
  try {
    stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
    video.srcObject = stream;
    await video.play();
    document.getElementById('qr-scanner')?.classList.remove('hidden');
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    let stopped = false;
    state.scannerStop = () => {
      stopped = true;
      stream.getTracks().forEach((track) => track.stop());
      state.scannerStop = null;
      document.getElementById('qr-scanner')?.classList.add('hidden');
    };
    const tick = async () => {
      if (stopped || !ctx || !video.videoWidth) {
        if (!stopped) requestAnimationFrame(tick);
        return;
      }
      canvas.width = video.videoWidth;
      canvas.height = video.videoHeight;
      ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
      const image = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = jsQR(image.data, image.width, image.height);
      if (code?.data) {
        state.scannerStop?.();
        await addTotpFromUri(code.data);
        return;
      }
      requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  } catch (error) {
    stream?.getTracks().forEach((track) => track.stop());
    state.scannerStop = null;
    setStatus(`Camera failed: ${String(error)}`, 'bad');
  }
}

function stopScanner(): void {
  state.scannerStop?.();
}

function render(): void {
  if (!state.unlocked) {
    app.innerHTML = renderLock();
    bindLock();
    return;
  }

  app.innerHTML = `
    <section class="shell">
      <header class="top">
        <div class="brand">
          <img class="brand-mark" src="icon.png" alt="" aria-hidden="true" />
          <div>
            <h1>Fenko Vault</h1>
            <p class="muted">${getPasskeys().length} passkeys, ${getTotpEntries().length} 2FA codes</p>
          </div>
        </div>
        <a class="icon-btn" href="${FEEDBACK_URL}" target="_blank" rel="noopener noreferrer" aria-label="Send feedback" title="Send feedback">
          <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M21 11.5a8.38 8.38 0 0 1-.9 3.8 8.5 8.5 0 0 1-7.6 4.7 8.38 8.38 0 0 1-3.8-.9L3 21l1.9-5.7a8.38 8.38 0 0 1-.9-3.8 8.5 8.5 0 0 1 4.7-7.6 8.38 8.38 0 0 1 3.8-.9h.5a8.48 8.48 0 0 1 8 8v.5z"></path>
          </svg>
        </a>
        <button id="lock-btn" class="icon-btn" aria-label="Lock vault" ${canLock() ? '' : 'disabled'}>
          <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <rect x="4" y="11" width="16" height="10" rx="2"></rect>
            <path d="M8 11V7a4 4 0 0 1 8 0v4"></path>
          </svg>
        </button>
      </header>
      ${state.status ? `<div class="panel ${state.statusKind}">${escapeHtml(state.status)}</div>` : ''}
      <div id="tab-content">${renderTab()}</div>
    </section>
    <div class="bottombar">
      ${
        state.tab === 'vault'
          ? `<div class="search-container">
        <svg class="search-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <circle cx="11" cy="11" r="8"></circle>
          <path d="m21 21-4.35-4.35"></path>
        </svg>
        <input type="text" id="search-input" class="search-input" placeholder="Search vault"
          autocomplete="off" autocapitalize="off" value="${escapeHtml(state.search)}" />
        <button id="search-clear" class="search-clear" aria-label="Clear search" ${state.search.trim() ? '' : 'hidden'}>&times;</button>
      </div>`
          : ''
      }
      <nav class="tabs">
        ${tabButton('vault', 'Vault')}
        ${tabButton('add', 'Add')}
        ${tabButton('sync', 'Sync')}
        ${tabButton('tools', 'Tools')}
      </nav>
    </div>
  `;
  bindCommon();
  bindTabContent();
}

function bindTabContent(): void {
  if (state.tab === 'vault') bindVault();
  if (state.tab === 'add') bindAdd();
  if (state.tab === 'sync') bindSync();
  if (state.tab === 'tools') bindTools();
  applyProgressWidths();
}

/**
 * Apply the TOTP countdown widths. These have to be set through the CSSOM
 * rather than a `style="width:..."` attribute: the WebView now ships a strict
 * Content-Security-Policy, and `style-src 'self'` blocks inline style
 * attributes. CSSOM assignment is unaffected.
 */
function applyProgressWidths(): void {
  document.querySelectorAll<HTMLElement>('[data-progress]').forEach((el) => {
    const value = Number(el.dataset.progress);
    el.style.width = `${Number.isFinite(value) ? Math.min(100, Math.max(0, value)) : 0}%`;
  });
}

function updateTabContent(): void {
  const content = document.getElementById('tab-content');
  if (!content) return;
  content.innerHTML = renderTab();
  bindTabContent();
}

function tabButton(tab: Tab, label: string): string {
  return `<button class="${state.tab === tab ? 'active' : ''}" data-tab="${tab}">${label}</button>`;
}

function renderTab(): string {
  if (state.tab === 'vault') return renderVault();
  if (state.tab === 'add') return renderAdd();
  if (state.tab === 'sync') return renderSync();
  return renderTools();
}

function matchesSearch(parts: Array<string | null | undefined>): boolean {
  const query = state.search.trim().toLowerCase();
  if (!query) return true;
  return parts.filter(Boolean).join(' ').toLowerCase().includes(query);
}

// Indents a folder option by depth, since <option> ignores CSS padding.
const FOLDER_INDENT = '\u00a0\u00a0\u00a0';

function folderOptions(nodes: FolderNode[], rootLabel: string, selected: string): string {
  return [
    `<option value="">${escapeHtml(rootLabel)}</option>`,
    ...nodes.map(
      (node) =>
        `<option value="${escapeHtml(node.id)}" ${node.id === selected ? 'selected' : ''}>` +
        `${FOLDER_INDENT.repeat(node.depth - 1)}${escapeHtml(node.name)}</option>`
    ),
  ].join('');
}

/** Whether a record sits in the chosen folder or below it; everything when none is chosen. */
function folderFilter(folders: FolderState): (kind: 'passkey' | 'totp', id: string) => boolean {
  if (!folderTree(folders.folders).some((node) => node.id === state.folder)) {
    state.folder = '';
    return () => true;
  }
  const scope = folderScope(folders.folders, state.folder);
  const folderOf = folderLookup(folders);
  return (kind, id) => scope.has(folderOf(kind, id));
}

/** The folder picker in an expanded vault item; empty until there are folders. */
let folderView: {
  raw: string | null;
  tree: FolderNode[];
  folderOf: ReturnType<typeof folderLookup>;
} | null = null;

// Every vault item asks; resolve the tree once per change, not once per item.
function currentFolderView(): NonNullable<typeof folderView> {
  const raw = localStorage.getItem(FOLDERS_STORAGE_KEY);
  if (folderView?.raw !== raw) {
    const folders = getFolderState();
    folderView = { raw, tree: folderTree(folders.folders), folderOf: folderLookup(folders) };
  }
  return folderView;
}

function folderPicker(kind: 'passkey' | 'totp', id: string): string {
  const { tree, folderOf } = currentFolderView();
  if (!tree.length) return '';
  const current = folderOf(kind, id) ?? '';
  return `<select data-file-kind="${kind}" data-file-id="${escapeHtml(id)}" aria-label="Folder">
    ${folderOptions(tree, 'No folder', current)}
  </select>`;
}

function renderVault(): string {
  const searching = Boolean(state.search.trim());
  const folders = getFolderState();
  const tree = folderTree(folders.folders);
  const inFolder = folderFilter(folders);
  const totp = getTotpEntries()
    .filter((entry) => inFolder('totp', entry.id))
    .filter((entry) => matchesSearch([entry.issuer, entry.account]))
    .sort((a, b) =>
      (a.issuer || a.account || '')
        .toLowerCase()
        .localeCompare((b.issuer || b.account || '').toLowerCase())
    );
  const passkeys = getPasskeys()
    .filter((passkey) => inFolder('passkey', passkey.id))
    .filter((passkey) =>
      matchesSearch([passkey.rpId, passkey.user?.name, passkey.user?.displayName])
    )
    .sort((a, b) => a.rpId.toLowerCase().localeCompare(b.rpId.toLowerCase()));
  const filtering = searching || Boolean(state.folder);
  return `
    ${
      tree.length
        ? `<select id="folder-filter" class="folder-filter" aria-label="Show one folder">
      ${folderOptions(tree, 'All folders', state.folder)}
    </select>`
        : ''
    }
    <section class="grid">
      <div>
        <h2>2FA codes</h2>
        <div class="stack">
          ${
            totp.length
              ? totp.map(renderTotpItem).join('')
              : `<div class="panel muted">${filtering ? 'No matching 2FA codes.' : 'No 2FA codes yet.'}</div>`
          }
        </div>
      </div>
      <div>
        <h2>Passkeys</h2>
        <div class="stack">
          ${
            passkeys.length
              ? passkeys.map(renderPasskeyItem).join('')
              : `<div class="panel muted">${filtering ? 'No matching passkeys.' : 'No passkeys yet.'}</div>`
          }
        </div>
      </div>
    </section>
  `;
}

function renderTotpItem(entry: StoredTotpEntry): string {
  if (entry.type === 'hotp') return renderHotpItem(entry);
  const { code, remaining } = codeFor(entry);
  const width = Math.max(2, (remaining / (entry.period || 30)) * 100);
  const expanded = state.expanded.has(entry.id);
  return `
    <article class="item totp-card" data-item-kind="totp" data-item-id="${escapeHtml(entry.id)}" data-expand="${escapeHtml(entry.id)}">
      <div class="item-head">
        <div class="totp-text">
          <h3>${escapeHtml(entry.issuer || 'Unknown issuer')}</h3>
          <p class="muted">${escapeHtml(entry.account || '')}</p>
        </div>
        <button class="code code-compact" data-copy="${escapeHtml(code)}">${escapeHtml(code)}</button>
      </div>
      <div class="progress"><div data-progress="${width}"></div></div>
      ${
        expanded
          ? `<div class="totp-details">
        <p class="muted">${escapeHtml(String(entry.type || 'totp').toUpperCase())} &middot; ${escapeHtml(String(entry.algorithm))} &middot; ${escapeHtml(String(entry.digits))} digits &middot; ${escapeHtml(String(entry.period))}s period &middot; ${remaining}s left</p>
        <p class="muted">Added ${new Date(entry.createdAt).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })}</p>
        <button data-copy="${escapeHtml(code)}">Copy code</button>
        ${folderPicker('totp', entry.id)}
      </div>`
          : ''
      }
    </article>
  `;
}

function renderHotpItem(entry: StoredTotpEntry): string {
  const code = issuedHotpCodes.get(entry.id);
  const id = escapeHtml(entry.id);
  const expanded = state.expanded.has(entry.id);
  return `
    <article class="item totp-card" data-item-kind="totp" data-item-id="${id}" data-expand="${id}">
      <div class="item-head">
        <div class="totp-text">
          <h3>${escapeHtml(entry.issuer || 'Unknown issuer')}</h3>
          <p class="muted">${escapeHtml(entry.account || '')}</p>
        </div>
        ${
          code
            ? `<button class="code code-compact" data-copy="${escapeHtml(code)}">${escapeHtml(code)}</button>`
            : `<button class="code code-compact" data-hotp-next="${id}">Get code</button>`
        }
      </div>
      ${
        expanded
          ? `<div class="totp-details">
        <p class="muted">HOTP &middot; ${escapeHtml(String(entry.algorithm))} &middot; ${escapeHtml(String(entry.digits))} digits &middot; counter ${escapeHtml(String(entry.counter || 0))}</p>
        <p class="muted">Added ${new Date(entry.createdAt).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })}</p>
        ${code ? `<button data-copy="${escapeHtml(code)}">Copy code</button>` : ''}
        <button data-hotp-next="${id}">Next code</button>
        ${folderPicker('totp', entry.id)}
      </div>`
          : ''
      }
    </article>
  `;
}

function renderPasskeyItem(passkey: StoredPasskey): string {
  const account = passkey.user?.name || passkey.user?.displayName || 'Unknown account';
  const created = passkey.createdAt
    ? new Date(passkey.createdAt).toLocaleDateString(undefined, {
        day: 'numeric',
        month: 'short',
        year: 'numeric',
      })
    : null;
  const count = Number.isFinite(Number(passkey.counter)) ? Math.max(0, Number(passkey.counter)) : 0;
  const uses = count === 0 ? 'not used yet' : count === 1 ? 'used once' : `used ${count} times`;
  // Only a vault with folders has anything to expand a passkey for.
  const picker = folderPicker('passkey', passkey.id);
  const id = escapeHtml(passkey.id);
  return `
    <article class="item passkey-card" data-item-kind="passkey" data-item-id="${id}" ${picker ? `data-expand="${id}"` : ''}>
      <div class="item-head">
        <div class="passkey-glyph" aria-hidden="true">
          <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <circle cx="7.5" cy="15.5" r="5.5"></circle>
            <path d="m21 2-9.6 9.6"></path>
            <path d="m15.5 7.5 3 3L22 7l-3-3"></path>
          </svg>
        </div>
        <div class="passkey-text">
          <h3>${escapeHtml(passkey.rpId)}</h3>
          <p class="muted">${escapeHtml(account)}</p>
        </div>
      </div>
      <p class="muted passkey-meta">${created ? `Created ${escapeHtml(created)} &middot; ` : ''}${uses}</p>
      ${picker && state.expanded.has(passkey.id) ? `<div class="totp-details">${picker}</div>` : ''}
    </article>
  `;
}

function renderAdd(): string {
  return `
    <section class="grid">
      <form id="totp-uri-form" class="panel stack">
        <h2>Add 2FA by URI</h2>
        <textarea name="uri" placeholder="otpauth://totp/... or setup key" spellcheck="false" autocapitalize="off"></textarea>
        <div class="row">
          <button class="primary" type="submit">Add URI</button>
          <button type="button" id="scan-qr">Scan QR</button>
        </div>
        <div id="qr-scanner" class="scanner hidden">
          <video id="qr-video" playsinline muted></video>
          <canvas id="qr-canvas" class="hidden"></canvas>
          <button type="button" id="stop-qr">Stop camera</button>
        </div>
      </form>
      <form id="totp-manual-form" class="panel stack">
        <h2>Add 2FA manually</h2>
        <input name="issuer" placeholder="Service (e.g. GitHub)" />
        <input name="account" placeholder="Account (optional)" />
        <input name="secret" placeholder="Setup key" spellcheck="false" autocapitalize="off" autocomplete="off" />
        <div class="row">
          <select name="algorithm">
            <option>SHA1</option>
            <option>SHA256</option>
            <option>SHA512</option>
          </select>
          <input name="digits" type="number" value="6" min="6" max="10" />
        </div>
        <div class="row">
          <select name="type">
            <option value="totp">TOTP</option>
            <option value="hotp">HOTP</option>
          </select>
          <input name="period" type="number" value="30" min="1" />
          <input name="counter" type="number" value="0" min="0" />
        </div>
        <button class="primary" type="submit">Add code</button>
      </form>
    </section>
  `;
}

function renderSync(): string {
  const config = getSyncConfig();
  const chain = loadJson<SyncChain | null>(SYNC_DEVICES_KEY, null);
  const connected = state.sync?.connected;
  const relays = getRelays();
  return `
    <section class="grid">
      ${renderSyncAlerts(config)}
      <div class="panel stack">
        <h2>Current sync</h2>
        <p class="muted">${config.enabled ? 'Enabled' : 'Off'} ${connected ? 'and connected' : ''}</p>
        <p class="small-code">${escapeHtml(config.chainId || 'No chain')}</p>
        <div class="row">
          <button id="sync-now" ${config.enabled ? '' : 'disabled'}>Sync now</button>
          <button class="danger" id="leave-sync" ${config.enabled ? '' : 'disabled'}>Leave</button>
        </div>
        <div class="stack">
          ${
            chain?.devices?.length
              ? chain.devices
                  .map(
                    (device) => `
                      <div class="item">
                        <h3>${escapeHtml(device.name)}</h3>
                        <p class="muted">${escapeHtml(device.deviceType)} ${device.isThisDevice ? '(this device)' : ''}</p>
                      </div>
                    `
                  )
                  .join('')
              : '<p class="muted">No devices listed.</p>'
          }
        </div>
      </div>
      ${renderSyncV5(config)}
      ${renderChains(config)}
      ${renderSyncHealth(config)}
      ${
        pendingMnemonic
          ? `
      <div class="panel stack" id="recovery-phrase-panel">
        <h2>Save your recovery phrase</h2>
        <p class="muted">Write these ${pendingMnemonic.split(/\s+/).length} words down and keep them somewhere safe. You'll enter them on your other devices to join this chain. Anyone with them can access your vault, and they won't be shown again.</p>
        <div class="small-code mnemonic-display">${escapeHtml(pendingMnemonic)}</div>
        <div class="row">
          <button id="copy-phrase" class="primary" type="button">Copy phrase</button>
          <button id="ack-phrase" type="button">I've saved it</button>
        </div>
      </div>`
          : ''
      }
      ${
        config.enabled
          ? `
      <div class="panel stack">
        <h2>Add another device</h2>
        <p class="muted">This device is already in a sync chain. To add another device, open this app there and join with your recovery phrase. To start over, leave the current chain first.</p>
      </div>`
          : `
      <form id="create-sync-form" class="panel stack">
        <h2>Create chain</h2>
        <input name="deviceName" value="${escapeHtml(defaultDeviceName())}" />
        <select name="wordCount" aria-label="Recovery phrase length">
          ${WORD_COUNTS.map((count) => `<option value="${count}" ${count === DEFAULT_WORD_COUNT ? 'selected' : ''}>${count}-word recovery phrase</option>`).join('')}
        </select>
        <button class="primary" type="submit">Create chain</button>
      </form>
      <form id="join-sync-form" class="panel stack">
        <h2>Join chain</h2>
        <input name="deviceName" value="${escapeHtml(defaultDeviceName())}" />
        <textarea name="mnemonic" placeholder="12- or 24-word recovery phrase"></textarea>
        <button class="primary" type="submit">Join</button>
      </form>`
      }
      <div class="panel stack">
        <h2>Relays</h2>
        <textarea id="relay-list" spellcheck="false">${escapeHtml(relays.join('\n'))}</textarea>
        <button id="save-relays">Save relays</button>
      </div>
    </section>
  `;
}

const BRIDGE_REASONS: Record<BridgeEnd, string> = {
  [BridgeEnd.Upgraded]: 'every device has updated',
  [BridgeEnd.Expired]: 'its 90 days are over',
  [BridgeEnd.User]: 'you turned it off',
  [BridgeEnd.Approval]: 'device approval is on',
  [BridgeEnd.NewChain]: 'this chain was created on this version',
};

const APPROVAL_WARNING =
  'Once device approval is on, your recovery phrase alone no longer adds a device or recovers synced data: a new device must be approved from one already approved. If you lose every approved device, only a backup brings your vault back. It cannot be turned off for this chain, and devices on older app versions stop syncing.';
// A mistyped recovery phrase decodes to another seed, so to another chain.
const ALONE_WARNING =
  'No other device is on this sync chain. If you joined with a recovery phrase, check its words: a wrong word joins a different, empty chain. Leave sync and join again.';

function peerLabel(sync: PeerSync | null): string {
  if (sync === PeerSync.InSync) return 'in sync';
  if (sync === PeerSync.Diverged) return 'not in sync yet';
  return 'not heard from';
}

/** Protocol, v4 bridge, device approval, per-device sync state and relay keys. */
function renderSyncV5(config: SyncConfig): string {
  if (!config.enabled || !config.chainId) return '';
  const stored = readSyncState(loadJson<unknown>(SYNC_STATE_KEY, null), config.chainId);
  if (stored.kind === 'newer') {
    return `<div class="panel stack"><h2>Sync protocol</h2><p class="muted">${escapeHtml(NEWER_SYNC_STATE)}</p></div>`;
  }
  if (stored.kind === 'missing') return '';

  const digest = vaultDigest(scopeFor(config.chainId).contents);
  const view = describeSync(stored.state, knownV4Devices(config), digest);
  const self = view.devices.find((device) => device.self);
  const approval = view.mode === ChainMode.Approval;
  const canManage = approval && self?.approved;
  const v4Key = state.sync?.v4RelayKey() ?? null;
  const bridge = view.bridge.on
    ? `<p class="muted">Also syncing with devices on older app versions (v4 bridge). It ends when every device has updated, or on ${escapeHtml(new Date(view.bridge.endsAt).toLocaleDateString())}. ${view.bridge.waiting} device(s) have not updated yet.</p>
       ${view.bridge.pending ? '<p class="muted">Checking whether devices on older versions share this chain. Nothing goes out in the old format until then.</p>' : ''}
       <button id="end-bridge" type="button">Stop syncing with older versions</button>`
    : `<p class="muted">v4 bridge off: ${escapeHtml(BRIDGE_REASONS[view.bridge.reason as BridgeEnd] || 'off')}.</p>`;
  const devices = view.devices
    .map((device) => {
      const status = device.self ? 'this device' : peerLabel(device.sync);
      const pending = approval && !device.approved;
      const action =
        canManage && !device.self
          ? pending
            ? `<button data-approve="${escapeHtml(device.id)}" type="button">Approve</button>`
            : `<button class="danger" data-evict="${escapeHtml(device.id)}" type="button">Evict</button>`
          : '';
      return `
        <div class="item">
          <h3>${escapeHtml(device.name)}</h3>
          <p class="muted">${escapeHtml(device.type)} · ${escapeHtml(status)}${pending ? ' · waiting for approval' : ''}</p>
          <p class="small-code">${escapeHtml(device.nostr)}</p>
          ${action}
        </div>`;
    })
    .join('');

  return `
      <div class="panel stack">
        <h2>Sync protocol v5</h2>
        ${bridge}
        <h3>Device approval</h3>
        ${
          approval
            ? `<p class="muted">On. New devices wait until an approved device approves them.${self?.approved ? '' : ' This device is waiting for approval.'}</p>`
            : `<p class="muted">Off. Anyone with the recovery phrase can add a device.</p>
               <p class="muted">${escapeHtml(APPROVAL_WARNING)}</p>
               <button id="enable-approval" type="button">Turn on device approval</button>`
        }
        <h3>Devices</h3>
        ${view.alone ? `<p class="status warn">${escapeHtml(ALONE_WARNING)}</p>` : ''}
        <div class="stack">${devices || '<p class="muted">No v5 devices yet.</p>'}</div>
        <h3>Relay keys</h3>
        <p class="muted">For relays that only accept listed keys: each device above signs with its own key${v4Key ? ', and older versions use the chain key' : ''}.</p>
        ${v4Key ? `<p class="small-code">${escapeHtml(v4Key)}</p>` : ''}
      </div>`;
}

// ── Chains: extra chains, and which chains carry each collection ───────

function chainLabel(config: SyncConfig, chainId: string): string {
  if (chainId === config.chainId) return 'Default chain';
  const extra = extraChains(config).find((chain) => chain.chainId === chainId);
  return extra?.label || `Chain ${chainId.slice(0, 8)}`;
}

function renderChains(config: SyncConfig): string {
  if (!config.enabled || !config.chainId) return '';
  const chains = currentChains(config);
  const rows = chains.ids
    .map((chainId) => {
      const sync = chainId === config.chainId ? state.sync : state.extraSyncs.get(chainId);
      const status = sync?.connected ? 'connected' : 'not connected';
      const leave =
        chainId === config.chainId
          ? ''
          : `<button class="danger" data-leave-chain="${escapeHtml(chainId)}" type="button">Leave</button>`;
      return `
        <div class="item">
          <h3>${escapeHtml(chainLabel(config, chainId))}</h3>
          <p class="muted">${escapeHtml(status)}${sync?.lastError ? ` · ${escapeHtml(sync.lastError)}` : ''}</p>
          <p class="small-code">${escapeHtml(chainId)}</p>
          ${leave}
        </div>`;
    })
    .join('');

  const folders = getFolderState();
  const names = new Map(folderTree(folders.folders).map((node) => [node.id, node.name]));
  const bound = collectionChains(folders, getShares(), chains);
  const collections = Object.entries(bound)
    .map(([folderId, on]) => {
      const boxes = chains.ids
        .map((chainId) => {
          const label = chainLabel(config, chainId);
          return `<label><input type="checkbox" data-bind-folder="${escapeHtml(folderId)}" data-bind-chain="${escapeHtml(chainId)}" data-bind-name="${escapeHtml(label)}" ${on.includes(chainId) ? 'checked' : ''} /> ${escapeHtml(label)}</label>`;
        })
        .join('');
      const note =
        on.length > 1
          ? `<p class="muted">On ${escapeHtml(on.map((id) => chainLabel(config, id)).join(', '))}: this device copies entries in this collection between these chains.</p>`
          : on.length === 0
            ? '<p class="muted">On no chain: its entries stay on this device.</p>'
            : '';
      return `
        <div class="item">
          <h3>${escapeHtml(names.get(folderId) || '')}</h3>
          <div class="stack">${boxes}</div>
          ${note}
        </div>`;
    })
    .join('');

  return `
      <div class="panel stack">
        <h2>Sync chains</h2>
        <p class="muted">Each chain has its own recovery phrase and devices. The default chain carries everything outside collections; other chains carry only the collections you bind to them.</p>
        <div class="stack">${rows}</div>
        <h3>Collections</h3>
        <p class="muted">A collection is a top-level folder. Choose the chains that carry it; its subfolders and entries follow it.</p>
        <div class="stack">${collections || '<p class="muted">No collections yet. Create a top-level folder under Tools to make one.</p>'}</div>
        <form id="add-chain-form" class="stack">
          <h3>Add a chain</h3>
          <input name="label" placeholder="Name" maxlength="64" />
          <textarea name="mnemonic" placeholder="Recovery phrase, to join an existing chain"></textarea>
          <div class="row">
            <button type="submit" name="create">Create new chain</button>
            <button type="submit" name="join">Join chain</button>
          </div>
        </form>
      </div>`;
}

// ── Sync health: local only, nothing here leaves the device ────────────

const MINUTE_MS = 60 * 1000;
// Rows shown in the app; the export holds the whole journal.
const JOURNAL_ROWS = 50;

const RELAY_STATES: Record<RelayState, string> = {
  [RelayState.Open]: 'connected',
  [RelayState.Connecting]: 'connecting',
  [RelayState.Closed]: 'disconnected',
};

/** The live report, or the stored journal while sync is not running. */
function syncReport(config: SyncConfig): MonitorReport | null {
  if (!config.enabled || !config.chainId) return null;
  const live = state.sync?.report();
  if (live) return live;
  const stored = loadJson<unknown>(SYNC_JOURNAL_KEY, null);
  return SyncMonitor.load(stored, config.chainId, { save() {} }).report();
}

// Names of v5 devices by id, for entries and alerts that carry an id prefix.
function v5DeviceNames(config: SyncConfig): Array<{ id: string; name: string }> {
  const stored = readSyncState(loadJson<unknown>(SYNC_STATE_KEY, null), config.chainId || '');
  if (stored.kind !== 'ready') return [];
  return Object.values(stored.state.roster.devices).map((card) => ({
    id: card.id,
    name: card.name || card.id.slice(0, 8),
  }));
}

function nameOf(id: string, names: Array<{ id: string; name: string }>): string {
  return names.find((device) => device.id.startsWith(id))?.name || id.slice(0, 8);
}

function alertText(alert: SyncAlert, names: Array<{ id: string; name: string }>): string {
  const name = nameOf(alert.device || '', names);
  switch (alert.kind) {
    case AlertKind.DeviceJoined:
      return `A new device joined this chain: ${name}. If you did not add it, turn on device approval and evict it.`;
    case AlertKind.Divergence:
      return `${name} has not matched this vault for over ${DIVERGENCE_ALERT_MS / MINUTE_MS} minutes, though it is online.`;
    case AlertKind.NoWrites:
      return `No relay has accepted a write for over ${WRITE_ALERT_MS / MINUTE_MS} minutes. Check your relays.`;
  }
}

function renderSyncAlerts(config: SyncConfig): string {
  const alerts = syncReport(config)?.alerts ?? [];
  if (alerts.length === 0) return '';
  const names = v5DeviceNames(config);
  const joined = alerts.some((alert) => alert.kind === AlertKind.DeviceJoined);
  return `
      <div class="panel stack">
        ${alerts.map((alert) => `<p class="status warn">${escapeHtml(alertText(alert, names))}</p>`).join('')}
        ${joined ? '<button id="dismiss-sync-alerts" type="button">Dismiss</button>' : ''}
      </div>`;
}

function journalText(entry: JournalEntry, names: Array<{ id: string; name: string }>): string {
  const device = nameOf(entry.device || '', names);
  const counts = `${entry.passkeys ?? 0} passkeys, ${entry.totp ?? 0} codes, ${entry.folders ?? 0} folders, ${entry.deletions ?? 0} deletions`;
  const texts: Record<JournalKind, string> = {
    [JournalKind.DeviceJoined]: `${device} joined the chain`,
    [JournalKind.DeviceEvicted]: `${device} was evicted`,
    [JournalKind.EpochRotated]: `Vault key replaced (epoch ${entry.epoch ?? 0})`,
    [JournalKind.SnapshotPublished]: `Vault published: ${counts}`,
    [JournalKind.SnapshotMerged]: `Vault from ${device} merged: ${counts}`,
    [JournalKind.ConflictsResolved]: `${entry.conflicts ?? 0} differing entries from ${device} resolved`,
    [JournalKind.RelayRejected]: `${entry.relay || ''} refused a write (${entry.reason || ''})`,
    [JournalKind.DivergenceDetected]: `${device} has differed from this vault for over ${DIVERGENCE_ALERT_MS / MINUTE_MS} minutes`,
    [JournalKind.DivergenceCleared]: `${device} matches this vault again`,
  };
  const repeat = entry.repeat ? ` (${entry.repeat} times)` : '';
  return texts[entry.kind] + repeat;
}

/** Per-relay health, per-device view and the sync journal. */
function renderSyncHealth(config: SyncConfig): string {
  const report = syncReport(config);
  if (!report) return '';
  const names = v5DeviceNames(config);
  const stored = readSyncState(loadJson<unknown>(SYNC_STATE_KEY, null), config.chainId || '');
  const view =
    stored.kind === 'ready'
      ? describeSync(stored.state, knownV4Devices(config), vaultDigest(vaultContents()))
      : null;

  const relays = report.relays
    .map((relay) => {
      const parts = [RELAY_STATES[relay.state]];
      if (relay.sent > 0) parts.push(`${relay.accepted} of ${relay.sent} writes accepted`);
      if (relay.rttMs !== null) parts.push(`round trip ${relay.rttMs} ms`);
      if (relay.lastAcceptedAt) {
        parts.push(`last accepted ${new Date(relay.lastAcceptedAt).toLocaleTimeString()}`);
      }
      if (relay.lastRejection) {
        parts.push(`last refused: ${relay.lastRejection.reason}`);
      }
      return `<div class="item"><h3>${escapeHtml(relay.url)}</h3><p class="muted">${escapeHtml(parts.join(' · '))}</p></div>`;
    })
    .join('');

  const devices = (view?.devices ?? [])
    .filter((device) => !device.self)
    .map((device) => {
      const seen = report.peers[device.id];
      const parts = [peerLabel(device.sync)];
      if (seen) parts.push(`last seen ${new Date(seen.at).toLocaleString()}`, `sync v${seen.v}`);
      return `<div class="item"><h3>${escapeHtml(device.name)}</h3><p class="muted">${escapeHtml(parts.join(' · '))}</p></div>`;
    });
  if (stored.kind === 'ready' && stored.state.bridge.on) {
    const chain = loadJson<SyncChain | null>(SYNC_DEVICES_KEY, null);
    for (const device of chain?.devices ?? []) {
      if (device.isThisDevice || device.id === config.deviceId) continue;
      if (stored.state.upgraded.includes(device.id)) continue;
      const seen = new Date(device.lastSeen).toLocaleString();
      devices.push(
        `<div class="item"><h3>${escapeHtml(device.name)}</h3><p class="muted">older version (v4 bridge) · last seen ${escapeHtml(seen)}</p></div>`
      );
    }
  }

  const journal = report.journal
    .slice(-JOURNAL_ROWS)
    .reverse()
    .map(
      (entry) =>
        `<p class="muted">${escapeHtml(new Date(entry.at).toLocaleString())} · ${escapeHtml(journalText(entry, names))}</p>`
    )
    .join('');

  return `
      <div class="panel stack">
        <h2>Sync health</h2>
        <h3>Relays</h3>
        <div class="stack">${relays || '<p class="muted">Not connected to any relay right now.</p>'}</div>
        <h3>Devices</h3>
        <div class="stack">${devices.join('') || '<p class="muted">No other devices yet.</p>'}</div>
        <h3>Sync journal</h3>
        <p class="muted">Kept on this device only and stored like your vault. It records no site names, accounts or keys.</p>
        <div class="stack">${journal || '<p class="muted">Nothing recorded yet.</p>'}</div>
        <button id="export-sync-journal" type="button" ${report.journal.length ? '' : 'disabled'}>Export journal</button>
      </div>`;
}

async function runSyncAction(action: SyncAction, deviceId: string, done: string): Promise<void> {
  try {
    await state.sync?.act(action, deviceId);
    setStatus(done);
  } catch (error) {
    setStatus(String(error instanceof Error ? error.message : error), 'bad');
  }
}

function renderTools(): string {
  return `
    <section class="grid">
      <div class="panel stack">
        <h2>Auto-lock</h2>
        <p class="muted">Locks the vault after inactivity. Unlocking uses your device's face, fingerprint, or screen lock.</p>
        <select id="autolock-minutes">
          ${[
            [0, 'Never'],
            [1, 'After 1 minute'],
            [5, 'After 5 minutes'],
            [15, 'After 15 minutes'],
            [30, 'After 30 minutes'],
          ]
            .map(
              ([value, label]) =>
                `<option value="${value}" ${autoLockMinutes() === value ? 'selected' : ''}>${label}</option>`
            )
            .join('')}
        </select>
      </div>
      ${renderFolders()}
      <div class="panel stack">
        <h2>Backup</h2>
        <h3>Export</h3>
        <p class="muted">Set a password to export an encrypted backup, or leave it blank to export plain JSON. Exports copy to the clipboard and save to a file you choose.</p>
        <input type="password" id="export-password" placeholder="Backup password (optional)"
          autocomplete="new-password" autocapitalize="off" value="${escapeHtml(state.exportPassword)}" />
        <input type="password" id="export-password-confirm" placeholder="Confirm password"
          autocomplete="new-password" autocapitalize="off" value="${escapeHtml(state.exportPasswordConfirm)}" />
        <button class="primary" id="export-vault">Export backup</button>
        <h3>Import</h3>
        <textarea id="import-json" placeholder="Paste backup JSON">${escapeHtml(state.importJson)}</textarea>
        <input type="password" id="import-password" placeholder="Backup password (if encrypted)"
          autocomplete="off" autocapitalize="off" value="${escapeHtml(state.importPassword)}" />
        <button class="primary" id="import-vault">Import backup</button>
      </div>
      <div class="panel stack">
        <h2>Recycle bin</h2>
        <p class="muted">Deleted items are kept for 7 days, then removed for good. Long-press a vault item to delete it.</p>
        <div class="stack">
          ${
            getRecycleBin().length
              ? getRecycleBin()
                  .map((entry, index) => {
                    const daysLeft = Math.max(
                      1,
                      Math.ceil(
                        (entry.deletedAt + RECYCLE_TTL_MS - Date.now()) / (24 * 60 * 60 * 1000)
                      )
                    );
                    return `
                      <div class="item">
                        <h3>${escapeHtml(recycleLabel(entry))}</h3>
                        <p class="muted">${entry.kind === 'passkey' ? 'Passkey' : '2FA code'} &middot; gone in ${daysLeft}d</p>
                        <div class="row">
                          <button data-restore-bin="${index}">Restore</button>
                          <button class="danger" data-purge-bin="${index}">Delete now</button>
                        </div>
                      </div>
                    `;
                  })
                  .join('')
              : '<div class="item muted">Empty.</div>'
          }
        </div>
      </div>
      <div class="panel stack">
        <h2>Danger</h2>
        <button class="danger" id="wipe-vault">Wipe local vault</button>
      </div>
      <div class="panel stack">
        <h2>Feedback</h2>
        <p class="muted">
          Tell us how it's going. It takes under a minute, and if a website ever refuses one of your
          passkeys, that's the most useful thing you can report.
        </p>
        <a class="btn" href="${FEEDBACK_URL}" target="_blank" rel="noopener noreferrer">Send feedback</a>
      </div>
      <div class="panel stack about">
        <div class="brand">
          <img class="brand-mark" src="icon.png" alt="" aria-hidden="true" />
          <div>
            <h2 class="about-title">Fenko Vault</h2>
            <p class="muted">Version ${escapeHtml(__APP_VERSION__)} &middot; Fenko Limited, New Zealand</p>
          </div>
        </div>
        <p class="muted">
          Fenko Vault is a free, open-source project, offered by Fenko Limited to help the community
          manage passkeys and 2FA codes. The source code is MIT licensed &mdash; you can read it, audit it,
          and build it yourself.
        </p>
        <p class="muted">
          Your vault lives on this device. Optional sync sends only end-to-end encrypted bundles
          through the relays you choose &mdash; Fenko runs no server that can read your secrets.
          No analytics, no tracking.
        </p>
        <h3>No warranty</h3>
        <p class="muted">
          This software is provided &ldquo;as is&rdquo;, without warranty of any kind, express or implied,
          including merchantability, fitness for a particular purpose, and non-infringement. It is not a
          commercial service and comes with no support obligation, no uptime promise, and no guarantee
          against data loss. You use it at your own risk. To the maximum extent permitted by New Zealand
          law, Fenko Limited is not liable for any loss or damage arising from its use.
        </p>
        <nav class="link-list">
          <a href="https://fenko.nz/about">About Fenko</a>
          <a href="https://fenko.nz/contact">Contact</a>
          <a href="mailto:security@fenko.nz">security@fenko.nz</a>
          <a href="https://fenko.nz/terms-conditions">Terms of Service</a>
          <a href="https://fenko.nz/privacy-policy">Privacy Policy</a>
        </nav>
        <p class="muted">
          Built with open source: Saira (SIL OFL 1.1), jsQR, and noble cryptography (MIT).
          Fenko Vault source is MIT licensed.
        </p>
      </div>
    </section>
  `;
}

function renderFolders(): string {
  const folders = getFolderState();
  const tree = folderTree(folders.folders);
  // Only folders above the cap can take a child.
  const parents = tree.filter((node) => node.depth < MAX_FOLDER_DEPTH);
  return `
      <div class="panel stack">
        <h2>Folders</h2>
        <p class="muted">Group passkeys and 2FA codes, up to ${MAX_FOLDER_DEPTH} levels deep. Deleting a folder moves what it holds to its parent. Tap a vault item to file it.</p>
        <form id="folder-create-form" class="stack">
          <input name="name" placeholder="New folder name" maxlength="64" autocomplete="off" />
          <div class="row">
            <select name="parentId" aria-label="Parent folder">${folderOptions(parents, 'Top level', '')}</select>
            <button class="primary" type="submit">Add folder</button>
          </div>
        </form>
        <div class="stack">
          ${tree
            .map((node) => {
              const id = escapeHtml(node.id);
              const subtree = folderScope(folders.folders, node.id);
              const targets = parents.filter((item) => !subtree.has(item.id));
              return `
            <div class="item stack folder-item depth-${node.depth}">
              <form class="row" data-folder-rename="${id}">
                <input name="name" value="${escapeHtml(node.name)}" maxlength="64" aria-label="Folder name" />
                <button type="submit">Rename</button>
              </form>
              <div class="row">
                <select data-folder-move="${id}" aria-label="Move to">${folderOptions(targets, 'Top level', node.parentId ?? '')}</select>
                <button class="danger" data-folder-delete="${id}">Delete</button>
              </div>
            </div>`;
            })
            .join('')}
        </div>
      </div>`;
}

function renderLock(): string {
  return `
    <section class="lock">
      <img class="mark" src="icon.png" alt="" />
      <h1>Vault locked</h1>
      ${state.status ? `<div class="panel ${state.statusKind}">${escapeHtml(state.status)}</div>` : ''}
      <button class="primary" id="biometric-unlock-btn">Unlock</button>
    </section>
  `;
}

function bindCommon(): void {
  document.querySelectorAll<HTMLElement>('[data-tab]').forEach((button) => {
    button.addEventListener('click', () => {
      stopScanner();
      state.tab = button.dataset.tab as Tab;
      render();
    });
  });
  document.getElementById('lock-btn')?.addEventListener('click', lockVault);

  const searchInput = document.getElementById('search-input') as HTMLInputElement | null;
  searchInput?.addEventListener('input', () => {
    state.search = searchInput.value;
    document.getElementById('search-clear')?.toggleAttribute('hidden', !searchInput.value.trim());
    updateTabContent();
  });
  document.getElementById('search-clear')?.addEventListener('click', () => {
    state.search = '';
    if (searchInput) searchInput.value = '';
    document.getElementById('search-clear')?.setAttribute('hidden', '');
    updateTabContent();
    searchInput?.focus();
  });
}

let longPressFired = false;

function bindLongPress(el: HTMLElement, onLongPress: () => void): void {
  let timer = 0;
  let startX = 0;
  let startY = 0;
  el.addEventListener('pointerdown', (event) => {
    if ((event.target as HTMLElement).closest('button, select')) return;
    startX = event.clientX;
    startY = event.clientY;
    longPressFired = false;
    window.clearTimeout(timer);
    timer = window.setTimeout(() => {
      longPressFired = true;
      navigator.vibrate?.(40);
      onLongPress();
    }, 600);
  });
  const cancel = () => window.clearTimeout(timer);
  el.addEventListener('pointerup', cancel);
  el.addEventListener('pointercancel', cancel);
  el.addEventListener('pointerleave', cancel);
  el.addEventListener('pointermove', (event) => {
    if (Math.abs(event.clientX - startX) > 12 || Math.abs(event.clientY - startY) > 12) cancel();
  });
}

function bindVault(): void {
  const folderSelect = document.getElementById('folder-filter') as HTMLSelectElement | null;
  folderSelect?.addEventListener('change', () => {
    state.folder = folderSelect.value;
    updateTabContent();
  });
  document.querySelectorAll<HTMLSelectElement>('select[data-file-id]').forEach((select) => {
    select.addEventListener('change', () => {
      const kind = select.dataset.fileKind === 'passkey' ? 'passkey' : 'totp';
      const id = select.dataset.fileId || '';
      editFolders(
        (folders) => fileRecord(folders, kind, id, select.value || null),
        'Folder updated.'
      );
    });
  });
  document.querySelectorAll<HTMLElement>('[data-copy]').forEach((button) => {
    button.addEventListener('click', () => copyText(button.dataset.copy || ''));
  });
  document.querySelectorAll<HTMLElement>('[data-hotp-next]').forEach((button) => {
    button.addEventListener('click', () => {
      const code = issueHotpCode(button.dataset.hotpNext || '');
      if (code) copyText(code);
      updateTabContent();
    });
  });
  document.querySelectorAll<HTMLElement>('[data-item-kind]').forEach((item) => {
    bindLongPress(item, () => {
      void requestDelete(item.dataset.itemKind as 'passkey' | 'totp', item.dataset.itemId || '');
    });
  });
  document.querySelectorAll<HTMLElement>('[data-expand]').forEach((card) => {
    card.addEventListener('click', (event) => {
      if (longPressFired || (event.target as HTMLElement).closest('button, select')) return;
      const id = card.dataset.expand || '';
      if (state.expanded.has(id)) state.expanded.delete(id);
      else state.expanded.add(id);
      updateTabContent();
    });
  });
}

function bindAdd(): void {
  document.getElementById('totp-uri-form')?.addEventListener('submit', (event) => {
    event.preventDefault();
    const form = event.currentTarget as HTMLFormElement;
    const uri = String(new FormData(form).get('uri') || '').trim();
    // A bare setup key pasted here still needs a name, so hand it to the
    // manual form instead of rejecting it as a bad URI.
    if (!uri.includes('://') && checkSetupKey(uri).kind === 'valid') {
      const manual = document.getElementById('totp-manual-form') as HTMLFormElement | null;
      const secretField = manual?.elements.namedItem('secret') as HTMLInputElement | null;
      const issuerField = manual?.elements.namedItem('issuer') as HTMLInputElement | null;
      if (secretField && issuerField) {
        secretField.value = uri;
        form.reset();
        issuerField.focus();
        issuerField.scrollIntoView({ block: 'center' });
        setStatus('Setup key moved to "Add 2FA manually". Enter the service name and add it.');
        return;
      }
    }
    void addTotpFromUri(uri).catch((error) => setStatus(String(error), 'bad'));
  });
  document.getElementById('totp-manual-form')?.addEventListener('submit', (event) => {
    event.preventDefault();
    void addTotpManual(event.currentTarget as HTMLFormElement).catch((error) =>
      setStatus(String(error), 'bad')
    );
  });
  document.getElementById('scan-qr')?.addEventListener('click', () => void startScanner());
  document.getElementById('stop-qr')?.addEventListener('click', stopScanner);
}

function bindSync(): void {
  document.getElementById('create-sync-form')?.addEventListener('submit', (event) => {
    event.preventDefault();
    void createSyncChain(event.currentTarget as HTMLFormElement).catch((error) =>
      setStatus(String(error), 'bad')
    );
  });
  document.getElementById('join-sync-form')?.addEventListener('submit', (event) => {
    event.preventDefault();
    void joinSyncChain(event.currentTarget as HTMLFormElement).catch((error) =>
      setStatus(String(error), 'bad')
    );
  });
  document.getElementById('sync-now')?.addEventListener('click', () => {
    allSyncs().forEach((sync) => sync.retryPending());
    void broadcastAll();
    void Promise.all(allSyncs().map((sync) => sync.requestSync())).then(() =>
      setStatus('Sync requested.')
    );
  });
  document.getElementById('leave-sync')?.addEventListener('click', leaveSync);
  document.getElementById('copy-phrase')?.addEventListener('click', () => {
    if (pendingMnemonic) {
      copyText(pendingMnemonic);
      setStatus('Recovery phrase copied.');
    }
  });
  document.getElementById('ack-phrase')?.addEventListener('click', () => {
    pendingMnemonic = null;
    render();
  });
  document.getElementById('save-relays')?.addEventListener('click', () => {
    const raw = (document.getElementById('relay-list') as HTMLTextAreaElement).value;
    setRelays(raw);
  });
  document.getElementById('end-bridge')?.addEventListener('click', async () => {
    const message = 'Devices on older app versions will stop syncing with this one.';
    if (!(await confirmDialog('Stop syncing with older versions?', message))) return;
    await runSyncAction(SyncAction.EndBridge, '', 'Stopped syncing with older versions.');
  });
  document.getElementById('dismiss-sync-alerts')?.addEventListener('click', async () => {
    const config = getSyncConfig();
    if (state.sync) {
      state.sync.dismissAlerts();
    } else if (config.chainId) {
      const stored = loadJson<unknown>(SYNC_JOURNAL_KEY, null);
      const monitor = SyncMonitor.load(stored, config.chainId, {
        save: (record) => saveJson(SYNC_JOURNAL_KEY, record),
      });
      monitor.dismiss();
      await monitor.flush();
    }
    render();
  });
  document.getElementById('export-sync-journal')?.addEventListener('click', () => {
    const report = syncReport(getSyncConfig());
    if (!report) return;
    saveBackupFile(backupFileName('fenko-vault-sync-journal'), journalExport(report.journal));
    setStatus('Sync journal exported.');
  });
  document.getElementById('add-chain-form')?.addEventListener('submit', (event) => {
    event.preventDefault();
    const join = ((event as SubmitEvent).submitter as HTMLButtonElement | null)?.name === 'join';
    const origin = join ? ChainOrigin.Joined : ChainOrigin.Created;
    void addExtraChain(event.currentTarget as HTMLFormElement, origin).catch((error) =>
      setStatus(String(error), 'bad')
    );
  });
  document
    .querySelectorAll<HTMLElement>('[data-leave-chain]')
    .forEach((button) =>
      button.addEventListener('click', () => void leaveExtraChain(button.dataset.leaveChain || ''))
    );
  document.querySelectorAll<HTMLInputElement>('[data-bind-chain]').forEach((box) =>
    box.addEventListener('change', () => {
      const { bindFolder, bindChain: chainId, bindName } = box.dataset;
      if (!bindFolder || !chainId) return;
      void bindChain(bindFolder, chainId, box.checked, bindName || '');
    })
  );
  document.getElementById('enable-approval')?.addEventListener('click', async () => {
    if (!(await confirmDialog('Turn on device approval?', APPROVAL_WARNING))) return;
    await runSyncAction(SyncAction.EnableApproval, '', 'Device approval is on.');
  });
  document.querySelectorAll<HTMLElement>('[data-approve]').forEach((button) =>
    button.addEventListener('click', () => {
      void runSyncAction(SyncAction.Approve, button.dataset.approve || '', 'Device approved.');
    })
  );
  document.querySelectorAll<HTMLElement>('[data-evict]').forEach((button) =>
    button.addEventListener('click', async () => {
      const message =
        'It stops receiving your vault. It keeps working copies of passkeys it already received until each is re-registered at its site.';
      if (!(await confirmDialog('Evict this device?', message))) return;
      await runSyncAction(SyncAction.Evict, button.dataset.evict || '', 'Device evicted.');
    })
  );
}

function bindFolders(): void {
  document.getElementById('folder-create-form')?.addEventListener('submit', (event) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget as HTMLFormElement);
    const name = String(form.get('name') || '');
    const parentId = String(form.get('parentId') || '') || null;
    editFolders((folders) => createFolder(folders, name, parentId), 'Folder added.');
  });
  document.querySelectorAll<HTMLFormElement>('form[data-folder-rename]').forEach((form) => {
    form.addEventListener('submit', (event) => {
      event.preventDefault();
      const id = form.dataset.folderRename || '';
      const name = String(new FormData(form).get('name') || '');
      editFolders((folders) => renameFolder(folders, id, name), 'Folder renamed.');
    });
  });
  document.querySelectorAll<HTMLSelectElement>('select[data-folder-move]').forEach((select) => {
    select.addEventListener('change', () => {
      const id = select.dataset.folderMove || '';
      const moved = editFolders(
        (folders) => moveFolder(folders, id, select.value || null),
        'Folder moved.'
      );
      if (!moved) render();
    });
  });
  document.querySelectorAll<HTMLElement>('[data-folder-delete]').forEach((button) => {
    button.addEventListener('click', async () => {
      const id = button.dataset.folderDelete || '';
      const name = folderTree(getFolderState().folders).find((node) => node.id === id)?.name;
      const ok = await confirmDialog(
        `Delete folder ${name || ''}?`,
        'What it holds moves to its parent folder. Nothing in it is deleted.'
      );
      if (ok) editFolders((folders) => deleteFolder(folders, id), 'Folder deleted.');
    });
  });
}

function bindTools(): void {
  bindFolders();
  document.querySelectorAll<HTMLElement>('[data-restore-bin]').forEach((button) => {
    button.addEventListener('click', () => {
      restoreFromBin(Number(button.dataset.restoreBin));
      render();
    });
  });
  document.querySelectorAll<HTMLElement>('[data-purge-bin]').forEach((button) => {
    button.addEventListener('click', () => void purgeFromBin(Number(button.dataset.purgeBin)));
  });
  document.getElementById('autolock-minutes')?.addEventListener('change', (event) => {
    const minutes = (event.currentTarget as HTMLSelectElement).value;
    localStorage.setItem(AUTOLOCK_KEY, minutes);
    setStatus(minutes === '0' ? 'Auto-lock off.' : `Auto-lock after ${minutes} min.`);
  });
  const exportPw = document.getElementById('export-password') as HTMLInputElement | null;
  exportPw?.addEventListener('input', () => {
    state.exportPassword = exportPw.value;
  });
  const exportPwConfirm = document.getElementById(
    'export-password-confirm'
  ) as HTMLInputElement | null;
  exportPwConfirm?.addEventListener('input', () => {
    state.exportPasswordConfirm = exportPwConfirm.value;
  });
  const importJson = document.getElementById('import-json') as HTMLTextAreaElement | null;
  importJson?.addEventListener('input', () => {
    state.importJson = importJson.value;
  });
  const importPw = document.getElementById('import-password') as HTMLInputElement | null;
  importPw?.addEventListener('input', () => {
    state.importPassword = importPw.value;
  });
  document
    .getElementById('export-vault')
    ?.addEventListener(
      'click',
      () => void exportBackup().catch((error) => setStatus(String(error), 'bad'))
    );
  document.getElementById('import-vault')?.addEventListener('click', () => {
    void importVault(importJson?.value ?? state.importJson).catch((error) =>
      setStatus(String(error), 'bad')
    );
  });
  document.getElementById('wipe-vault')?.addEventListener('click', () => {
    if (!confirm('Wipe all local vault data?')) return;
    localStorage.clear();
    window.AndroidBridge?.resetVault?.();
    allSyncs().forEach((sync) => sync.stop());
    state.sync = null;
    state.extraSyncs.clear();
    setStatus('Vault wiped.', 'warn');
  });
}

function bindLock(): void {
  document.getElementById('biometric-unlock-btn')?.addEventListener('click', startBiometricUnlock);
}

function setupPullToRefresh(): void {
  const indicator = document.createElement('div');
  indicator.className = 'ptr hidden';
  document.body.appendChild(indicator);
  const THRESHOLD = 80;
  let startY = 0;
  let active = false;
  let armed = false;

  document.addEventListener(
    'touchstart',
    (event) => {
      active = state.unlocked && window.scrollY <= 0;
      armed = false;
      if (active) startY = event.touches[0].clientY;
    },
    { passive: true }
  );
  document.addEventListener(
    'touchmove',
    (event) => {
      if (!active) return;
      const delta = event.touches[0].clientY - startY;
      if (delta > 24 && window.scrollY <= 0) {
        armed = delta > THRESHOLD;
        indicator.textContent = armed ? 'Release to sync' : 'Pull to sync';
        indicator.classList.remove('hidden');
      } else {
        armed = false;
        indicator.classList.add('hidden');
      }
    },
    { passive: true }
  );
  document.addEventListener(
    'touchend',
    () => {
      if (!active) return;
      active = false;
      if (!armed) {
        indicator.classList.add('hidden');
        return;
      }
      indicator.textContent = 'Syncing…';
      void (async () => {
        try {
          if (state.sync) {
            await Promise.all(allSyncs().map((sync) => sync.requestSync()));
            setStatus('Sync requested.');
          } else {
            setStatus('Refreshed.');
          }
        } catch (error) {
          setStatus(String(error), 'bad');
        } finally {
          indicator.classList.add('hidden');
          render();
        }
      })();
    },
    { passive: true }
  );
}

let pointerDown = false;

window.__fenkoNativeRefresh = (snapshot?: string) => {
  const before = JSON.stringify([getPasskeys(), getTotpEntries()]);
  mergeNativeSnapshot(snapshot);
  repairPasskeyIds();
  if (before !== JSON.stringify([getPasskeys(), getTotpEntries()])) {
    void broadcastAll();
    render();
  }
};

async function boot(): Promise<void> {
  localStorage.removeItem(LEGACY_LOCK_KEY);
  purgeRecycleBin();
  mergeNativeSnapshot();
  const repaired = repairPasskeyIds();
  state.unlocked = !localStorage.getItem(LOCKED_FLAG_KEY);
  if (state.unlocked) await bootSync();
  if (repaired) void broadcastAll();
  render();
  mirrorVaultToAndroid();
  setupPullToRefresh();
  document.addEventListener(
    'pointerdown',
    () => {
      pointerDown = true;
      touchActivity();
    },
    { passive: true }
  );
  document.addEventListener('pointerup', () => (pointerDown = false), { passive: true });
  document.addEventListener('pointercancel', () => (pointerDown = false), { passive: true });
  document.addEventListener('keydown', touchActivity, { passive: true });
  window.setInterval(() => {
    maybeAutoLock();
    // Re-rendering mid-press would destroy the card under a long-press.
    if (state.unlocked && state.tab === 'vault' && !pointerDown) updateTabContent();
  }, 1000);
}

void boot().catch((error) => {
  app.innerHTML = `<section class="lock"><h1>Boot failed</h1><pre>${escapeHtml(String(error))}</pre></section>`;
});
