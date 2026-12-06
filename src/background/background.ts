import { cleanSyncConfig } from '../sync/config';
import {
  restoreRecord,
  mergeRecords,
  mergeDeletions,
  vaultDigest,
  SYNC_DELETIONS_KEY,
  type RecordOrder,
  type SyncDeletion,
} from '../sync/merge';
import { SyncAction, type VaultContentsV5 } from '../sync/sync-session';
import { stampEdit } from '../sync/hlc';
import {
  ChainOrigin,
  SYNC_STATE_KEY,
  createSyncState,
  describeSync,
  readSyncState,
  syncStateKey,
  type SyncStateV5,
} from '../sync/sync-state';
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
} from '../sync/chains';
import { CHAIN_SEEDS_KEY, loadChainSeeds, saveChainSeeds } from '../crypto/chain-seed-store';
import { repairCredentialIds, toBase64Url } from '../sync/credential-ids';
import {
  generateMnemonic,
  validateMnemonic,
  mnemonicToBytes,
  deriveEd25519Keypair,
} from '../crypto/bip39';
import {
  SyncService,
  syncService,
  type SyncPasskey,
  type SyncTotpEntry,
  type SyncVaultAdapter,
} from '../sync/sync-service';
import {
  AUTO_LOCK_ALARM,
  AUTO_LOCK_SETTING_KEY,
  secureStorage,
  StorageActivity,
  UnsupportedKdfError,
} from '../crypto/secure-storage';
import { checkVaultSecret, MAX_SECRET_LENGTH } from '../crypto/vault-secret';
import { decryptBackup, encryptBackup } from '../crypto/backup-crypto';
import {
  checkBackupPassword,
  DEFAULT_BACKUP_KDF,
  MIN_BACKUP_PASSWORD_LENGTH,
  UnsupportedBackupError,
  type BackupKdf,
} from '../porting/backup-format';
import { logger } from '../utils/logger';
import { arrayBufferToBase64, arrayBufferToBase64URL, base64urlToBase64 } from '../utils/base64';
import {
  createAuthenticatorData,
  createAttestationObjectNone,
  ANONYMOUS_AAGUID,
  PASSKEY_VAULT_AAGUID,
  type AuthenticatorDataOptions,
} from './cbor';
import { generatePasskeyKey, signWithPasskey } from './passkey-keys';
import {
  ensureBackupFlagsSnapshot,
  loadBackupFlagsSnapshot,
  loadWebAuthnFlags,
  saveWebAuthnFlags,
  transportsFor,
  type WebAuthnFlagSettings,
} from './webauthn-settings';
import {
  applyBackupRepairs,
  backupFlagsMayMismatch,
  backupFlagsOf,
  normalizeBackupFlags,
  stampLegacyBackupFlags,
  withBackupFlags,
  PRE_UPGRADE_BACKUP_FLAGS,
  type BackupFields,
  type BackupFlags,
  type BackupRepair,
} from '../sync/backup-flags';
import { verifyRelatedOrigin } from './related-origins';
import { removeDevice, removedDeviceIds } from '../sync/devices';
import {
  appendWebAuthnLog,
  clearWebAuthnLog,
  readWebAuthnLog,
  removeStoredWebAuthnLog,
} from './webauthn-log';
import { serializeClientData } from './client-data';
import { isSupportedAlgorithm, passkeyAlgorithm, pickAlgorithm } from '../utils/algorithms';
import { isRpIdValidForHost } from '../utils/rp-id';
import { hasStringId, wellFormedRecords } from '../utils/records';
import { DIALOG_MESSAGES, isVaultDialogSender } from '../utils/vault-dialog';
import { DialogBroker } from './dialog-broker';
import { noteSignIn, recentSignIns } from './recent-sign-ins';
import { needsSiteIcon, saveSiteIcon, clearSiteIcons } from '../site-icons';
import {
  selectPrfEval,
  getOrCreatePrfKey,
  computePrfResults,
  buildClientExtensionResults,
  usablePrfInput,
} from './prf';
import {
  generateTotp as generateTotpCode,
  generateHotp as generateHotpCode,
  parseOtpauth,
} from '../crypto/totp';
import {
  loadTotpEntries,
  saveTotpEntries,
  addTotpEntry as addTotpEntryStore,
  deleteTotpEntry as deleteTotpEntryStore,
  issueHotpCode,
  entryToSecretBytes,
  generateTotpId,
  TOTP_STORAGE_KEY,
  type StoredTotpEntry,
} from '../crypto/totp-store';
import { loadFolders, saveFolders } from '../crypto/folder-store';
import { deleteSyncJournal, loadSyncJournal, saveSyncJournal } from '../crypto/journal-store';
import { SYNC_JOURNAL_KEY, SyncMonitor } from '../sync/sync-monitor';
import {
  createFolder,
  deleteFolder,
  fileRecord,
  mergeFolderState,
  moveFolder,
  readFolderState,
  renameFolder,
  restoreFolders,
  FolderError,
  FolderErrorCode,
  FOLDERS_STORAGE_KEY,
  type FolderState,
} from '../sync/folders';

const PASSKEY_STORAGE_KEY = 'passkeys';
const SYNC_CONFIG_KEY = 'sync_config';
const SYNC_DEVICES_KEY = 'sync_devices';
const SYNC_STATUS_KEY = 'sync_status';
// Extra chains beside the default one (see sync/chains.ts); their seeds live apart.
const SYNC_CHAINS_KEY = 'sync_chains';
const EMPTY_FOLDERS: FolderState = { folders: [], memberships: [] };
const UPGRADE_BACKUP_REQUIRED_KEY = 'upgrade_backup_required_0_9_5';
/** How long a page may take back a passkey it stopped waiting for. */
const REGISTRATION_UNDO_MS = 10 * 60 * 1000;

/**
 * The content script's account of the calling frame, for clientData
 * crossOrigin/topOrigin. Absent fields mean a top-level, same-origin call.
 */
function callerFrame(payload: MessagePayload): { crossOrigin: boolean; topOrigin?: string } {
  const crossOrigin = payload.crossOrigin === true;
  const topOrigin = typeof payload.topOrigin === 'string' ? payload.topOrigin : undefined;
  return crossOrigin && topOrigin ? { crossOrigin, topOrigin } : { crossOrigin };
}

/**
 * Translate the user's Advanced settings, and the passkey's own backup flags,
 * into authenticator data flags.
 */
function toAuthenticatorDataOptions(
  flags: WebAuthnFlagSettings,
  backup: BackupFlags
): AuthenticatorDataOptions {
  return {
    userVerified: flags.userVerification === 'always',
    backupEligible: backup.backupEligible,
    backupState: backup.backupState,
    aaguid: flags.aaguid === 'zero' ? ANONYMOUS_AAGUID : PASSKEY_VAULT_AAGUID,
  };
}

interface StoredPasskey extends BackupFields {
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
  algorithm?: number; // COSE id; absent on records older than the field, meaning ES256
  // Fields from STORE_PASSKEY path (external passkeys)
  rawId?: string;
  response?: Record<string, unknown>;
}

interface SyncStatus {
  lastSyncAttempt: number | null;
  lastSyncSuccess: number | null;
  pendingChanges: number;
  connectionStatus: 'disconnected' | 'connecting' | 'connected' | 'error';
  lastError: string | null;
  localPasskeyCount: number;
  syncedPasskeyCount: number;
}

interface SyncConfig {
  enabled: boolean;
  chainId: string | null;
  deviceId: string | null;
  deviceName: string | null;
  seedHash: string | null;
}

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
  devices: SyncDevice[];
  /**
   * Written by older builds only. Nothing reads it, and it put the seed in
   * cleartext; stripCleartextChainSeed() removes it from PIN'd vaults.
   */
  seedHash?: string;
}

type MessagePayload = Record<string, unknown>;

interface ExtensionMessage {
  type: string;
  payload?: MessagePayload;
  requestId?: string;
  /** Which tab, frame and origin a web page's message came from; set by bindToWebPage. */
  requester?: string;
  timestamp?: number;
  deviceName?: string;
  wordCount?: number;
  mnemonic?: string;
  deviceId?: string;
}

/**
 * What a content script may ask for. A content script runs in the web
 * page's renderer process, which a browser exploit can take over and use to
 * send any message the content script could, so these are the only
 * messages accepted from a web page: the ceremony itself, and nothing that
 * reads, exports, changes or deletes the vault or its settings.
 */
const WEB_PAGE_MESSAGES = new Set([
  DIALOG_MESSAGES.OPEN,
  DIALOG_MESSAGES.LAUNCH,
  DIALOG_MESSAGES.CANCEL,
  'CREATE_PASSKEY',
  'DISCARD_REGISTRATION',
  'GET_PASSKEY',
  'CHECK_RP_ID',
  'NEEDS_SITE_ICON',
  'SAVE_SITE_ICON',
  'ACTIVATE_UI',
]);

/** The popup, options and other pages bundled with the extension. */
function isExtensionPage(sender: chrome.runtime.MessageSender): boolean {
  return typeof sender?.url === 'string' && sender.url.startsWith(chrome.runtime.getURL(''));
}

/** The web origin Chrome says a message came from, or null if it has none. */
function webOrigin(sender: chrome.runtime.MessageSender): string | null {
  try {
    const origin = sender.origin || new URL(sender.url || '').origin;
    return /^https?:\/\//.test(origin) ? origin : null;
  } catch {
    return null;
  }
}

/**
 * Whether a page on `origin` may use `rpId`: same-site by the Public Suffix
 * List, or authorized by the RP's Related Origin Requests file. Decided here
 * rather than in the content script, which would otherwise have to carry the
 * whole suffix list into every page.
 */
async function mayUseRpId(rpId: string, origin: string): Promise<boolean> {
  if (isRpIdValidForHost(rpId, new URL(origin).hostname)) return true;
  // A locked vault can neither list nor create passkeys, so it has no use
  // for a Related Origin Request: no fetch for a page while it is locked.
  if ((await secureStorage.isSetup()) && !secureStorage.isStorageUnlocked()) return false;
  return verifyRelatedOrigin(rpId, origin);
}

/** Refuse an RP ID the sending origin may not use. */
async function requireRpIdFor(rpId: string, origin: string): Promise<void> {
  if (await mayUseRpId(rpId, origin)) return;
  throw new Error(`RP ID ${rpId} is not valid for ${origin}`);
}

/**
 * Check a content script's message against Chrome's account of the sender,
 * and rewrite what the page could otherwise lie about: the origin written
 * into clientDataJSON, the RP ID it signs for, and whether it runs in a
 * cross-origin frame. Throws for anything a web page may not ask.
 */
async function bindToWebPage(
  message: ExtensionMessage,
  sender: chrome.runtime.MessageSender
): Promise<ExtensionMessage> {
  if (!WEB_PAGE_MESSAGES.has(message.type)) {
    throw new Error(`${message.type} is not available to web pages`);
  }
  const origin = webOrigin(sender);
  if (!origin) {
    throw new Error('Message from an unknown sender');
  }
  const host = new URL(origin).hostname;
  const payload: MessagePayload = { ...(message.payload || {}) };

  switch (message.type) {
    case DIALOG_MESSAGES.OPEN:
    case 'CREATE_PASSKEY':
    case 'GET_PASSKEY': {
      const publicKey = { ...((payload.publicKey as MessagePayload) || {}) };
      const rp = publicKey.rp as Record<string, unknown> | undefined;
      const rpId = String(publicKey.rpId ?? rp?.id ?? host);
      await requireRpIdFor(rpId, origin);
      publicKey.rpId = rpId;
      payload.publicKey = publicKey;
      payload.origin = origin;
      // A frame whose origin differs from the tab's top-level page is
      // cross-origin whatever the page claims.
      let tabOrigin: string | null = null;
      try {
        tabOrigin = sender.tab?.url ? new URL(sender.tab.url).origin : null;
      } catch {
        tabOrigin = null;
      }
      if (sender.frameId !== 0 && tabOrigin && tabOrigin !== origin) {
        payload.crossOrigin = true;
        payload.topOrigin = tabOrigin;
      } else if (sender.frameId === 0) {
        payload.crossOrigin = false;
        delete payload.topOrigin;
      }
      break;
    }
    case 'NEEDS_SITE_ICON':
    case 'SAVE_SITE_ICON':
      // Only a page of the site itself may supply its icon.
      if (!isRpIdValidForHost(String(payload.rpId || ''), host)) {
        throw new Error('A page may only supply its own site icon');
      }
      break;
    case 'CHECK_RP_ID':
      // Answered for the origin Chrome reports, not one the page names.
      payload.origin = origin;
      break;
  }
  return { ...message, payload, requester: `${sender.tab?.id}:${sender.frameId}:${origin}` };
}

/**
 * The vault has a PIN and is locked. Responses carry `code: 'VAULT_LOCKED'`
 * so the content script can tell this apart from an empty vault.
 */
class VaultLockedError extends Error {
  readonly code = 'VAULT_LOCKED';

  constructor() {
    super('Secure storage is locked. Please unlock with master password.');
    this.name = 'VaultLockedError';
  }
}

/** Why a new master PIN or passphrase cannot be used, or null. */
function vaultSecretProblem(secret: unknown): string | null {
  switch (checkVaultSecret(secret)) {
    case 'too-short':
      return 'Use a PIN of at least 4 digits or a passphrase of at least 8 characters';
    case 'too-long':
      return `Use at most ${MAX_SECRET_LENGTH} characters`;
    default:
      return null;
  }
}

class BackgroundService {
  private isInitialized: boolean;
  private sessionRestored: Promise<unknown>;
  private vaultJobs: Promise<unknown> = Promise.resolve();
  /** Passkeys made for a web page recently, by request, so the page can take one back. */
  private recentRegistrations = new Map<
    string,
    { requester: string; credentialId: string; at: number }
  >();

  /** The vault's ceremony dialogs, and the approvals they give. */
  private dialogs = new DialogBroker({
    assertUnlocked: async () => {
      if ((await secureStorage.isSetup()) && !secureStorage.isStorageUnlocked()) {
        throw new VaultLockedError();
      }
    },
    passkeysFor: async (rpId) => (await this.loadPasskeys()).filter((p) => p.rpId === rpId),
    retryCandidates: async (rpId) => {
      const recent = await recentSignIns(rpId);
      const candidates = new Map<string, { synced: boolean }>();
      if (recent.size === 0) return candidates;
      const fallback = await this.fallbackBackupFlags();
      for (const passkey of await this.loadPasskeys()) {
        if (passkey.rpId !== rpId || !recent.has(passkey.id)) continue;
        if (!backupFlagsMayMismatch(passkey)) continue;
        candidates.set(passkey.id, { synced: backupFlagsOf(passkey, fallback).backupEligible });
      }
      return candidates;
    },
  });

  private withVault<T>(operation: () => Promise<T>): Promise<T> {
    const result = this.vaultJobs.then(operation);
    this.vaultJobs = result.catch(() => {});
    return result;
  }
  private syncStatus: SyncStatus;
  private syncStatusLoaded: Promise<void>;
  /** One sync service per extra chain, by chain id; the default chain uses syncService. */
  private extraSyncs = new Map<string, SyncService>();
  /** When each extra chain last had a snapshot accepted by a relay. */
  private extraPublished = new Map<string, number>();

  constructor() {
    this.isInitialized = false;
    this.syncStatus = {
      lastSyncAttempt: null,
      lastSyncSuccess: null,
      pendingChanges: 0,
      connectionStatus: 'disconnected',
      lastError: null,
      localPasskeyCount: 0,
      syncedPasskeyCount: 0,
    };
    // A restarted worker must build on the persisted status, not the defaults.
    this.syncStatusLoaded = this.loadSyncStatus();
    // MV3: listeners must be attached synchronously at SW wake, before any
    // await — otherwise the first message after a cold start is dropped with
    // "Could not establish connection. Receiving end does not exist."
    secureStorage.onAutoLock = () => {
      void syncService.disconnect();
      void this.stopExtraSyncs();
      void clearWebAuthnLog();
    };
    // Messages wait for this, so a worker restarted by a request answers it
    // with the unlock the previous worker held.
    this.sessionRestored = secureStorage.restoreSession().catch((error) => {
      console.error('Failed to restore the unlocked session:', error);
    });
    this.setupMessageHandlers();
    this.setupLifecycleHandlers();
    this.initialize();
  }

  // ==================== STORAGE HELPERS ====================
  // When secure storage is set up and unlocked, passkeys are stored encrypted.
  // Otherwise, falls back to raw chrome.storage.local for backwards compatibility.

  private get useSecureStorage(): boolean {
    return secureStorage.isStorageUnlocked();
  }

  private async loadPasskeys(activity = StorageActivity.Record): Promise<StoredPasskey[]> {
    if (this.useSecureStorage) {
      return wellFormedRecords(
        (await secureStorage.getPasskeys(activity)) as unknown as StoredPasskey[]
      );
    }
    if (await secureStorage.isSetup()) {
      throw new VaultLockedError();
    }
    const result = await chrome.storage.local.get(PASSKEY_STORAGE_KEY);
    return wellFormedRecords(result[PASSKEY_STORAGE_KEY] || []);
  }

  private async savePasskeys(
    passkeys: StoredPasskey[],
    activity = StorageActivity.Record
  ): Promise<void> {
    if (this.useSecureStorage) {
      await secureStorage.storePasskeys(passkeys as unknown as Record<string, unknown>[], activity);
      return;
    }
    if (await secureStorage.isSetup()) {
      throw new VaultLockedError();
    }
    await chrome.storage.local.set({ [PASSKEY_STORAGE_KEY]: passkeys });
  }

  /**
   * Copy the raw passkey/TOTP/sync state into the (just-unlocked) encrypted
   * store. Raw is written by every mutation regardless of lock state, so it is
   * the authoritative freshest copy; the encrypted store can be stale after
   * changes made while locked. Called on setup and unlock to prevent those
   * changes from being lost when a later save reads back the encrypted copy.
   */
  private async reconcileSecureStorageFromRaw(): Promise<void> {
    if (!secureStorage.isStorageUnlocked()) return;

    const configResult = await chrome.storage.local.get(SYNC_CONFIG_KEY);
    const config: SyncConfig = configResult[SYNC_CONFIG_KEY];
    if (config?.seedHash) {
      await secureStorage.storeSyncConfig({
        chainId: config.chainId || '',
        deviceId: config.deviceId || '',
        deviceName: config.deviceName || '',
        seedHash: config.seedHash,
        enabled: config.enabled || false,
      });
    }

    // A missing raw key means the encrypted copy is the only one (a migrated
    // vault), not that the vault is empty, so leave that store alone.
    const passkeysResult = await chrome.storage.local.get(PASSKEY_STORAGE_KEY);
    const passkeys: StoredPasskey[] = passkeysResult[PASSKEY_STORAGE_KEY] || [];
    if (passkeysResult[PASSKEY_STORAGE_KEY] !== undefined) {
      await secureStorage.storePasskeys(passkeys as unknown as Record<string, unknown>[]);
    }

    const totpResult = await chrome.storage.local.get('totp_entries');
    const totpEntries: StoredTotpEntry[] = totpResult['totp_entries'] || [];
    if (totpResult['totp_entries'] !== undefined) {
      await secureStorage.storeTotpEntries(totpEntries as unknown as Record<string, unknown>[]);
    }

    const foldersResult = await chrome.storage.local.get(FOLDERS_STORAGE_KEY);
    if (foldersResult[FOLDERS_STORAGE_KEY] !== undefined) {
      await secureStorage.storeFolders(
        readFolderState(foldersResult[FOLDERS_STORAGE_KEY]) as unknown as Record<string, unknown>
      );
    }

    const journal = (await chrome.storage.local.get(SYNC_JOURNAL_KEY))[SYNC_JOURNAL_KEY];
    if (journal) {
      await secureStorage.storeSyncJournal(journal);
    }

    if (passkeys.length > 0 || totpEntries.length > 0) {
      logger.info(
        `Reconciled secure storage from raw (${passkeys.length} passkeys, ${totpEntries.length} TOTP)`
      );
    }
  }

  /**
   * One-shot upgrade for vaults created before the encrypted store became
   * authoritative. Those builds wrote every mutation to raw storage and only
   * mirrored it into the encrypted copy while unlocked, so on upgrade the raw
   * keys can hold credentials the encrypted store never saw. Merge those in
   * (raw wins on conflict — it was the freshest copy) and then delete the
   * cleartext keys, which is what makes the PIN protect anything at rest.
   *
   * Deliberately not a plain reconcileSecureStorageFromRaw(): that overwrites
   * the encrypted store with raw wholesale and would wipe an already-migrated
   * vault, whose raw copy is legitimately absent. No-op once the keys are gone.
   */
  private async migrateLegacyRawStorage(): Promise<void> {
    if (!secureStorage.isStorageUnlocked()) return;

    const raw = await chrome.storage.local.get([
      PASSKEY_STORAGE_KEY,
      TOTP_STORAGE_KEY,
      FOLDERS_STORAGE_KEY,
      SYNC_JOURNAL_KEY,
      SYNC_CONFIG_KEY,
      CHAIN_SEEDS_KEY,
    ]);
    const rawConfig = raw[SYNC_CONFIG_KEY] as SyncConfig | undefined;
    const hasLegacyState =
      raw[PASSKEY_STORAGE_KEY] !== undefined ||
      raw[TOTP_STORAGE_KEY] !== undefined ||
      raw[FOLDERS_STORAGE_KEY] !== undefined ||
      raw[SYNC_JOURNAL_KEY] !== undefined ||
      raw[CHAIN_SEEDS_KEY] !== undefined ||
      Boolean(rawConfig?.seedHash);
    if (!hasLegacyState) return;

    const rawPasskeys = (raw[PASSKEY_STORAGE_KEY] || []) as StoredPasskey[];
    const rawTotp = (raw[TOTP_STORAGE_KEY] || []) as StoredTotpEntry[];

    if (rawPasskeys.length > 0) {
      const stored = (await secureStorage.getPasskeys()) as unknown as StoredPasskey[];
      const merged = new Map(stored.map((entry) => [entry.credentialId, entry]));
      for (const passkey of rawPasskeys) merged.set(passkey.credentialId, passkey);
      await secureStorage.storePasskeys([...merged.values()] as unknown as Record<
        string,
        unknown
      >[]);
    }

    if (rawTotp.length > 0) {
      const stored = (await secureStorage.getTotpEntries()) as unknown as StoredTotpEntry[];
      const merged = new Map(stored.map((entry) => [entry.id, entry]));
      for (const entry of rawTotp) merged.set(entry.id, entry);
      await secureStorage.storeTotpEntries([...merged.values()] as unknown as Record<
        string,
        unknown
      >[]);
    }

    // Only a PIN removal interrupted before its last step leaves raw folders.
    if (raw[FOLDERS_STORAGE_KEY] !== undefined) {
      const merged = mergeFolderState(await secureStorage.getFolders(), raw[FOLDERS_STORAGE_KEY]);
      await secureStorage.storeFolders(merged as unknown as Record<string, unknown>);
    }
    if (raw[SYNC_JOURNAL_KEY]) {
      await secureStorage.storeSyncJournal(raw[SYNC_JOURNAL_KEY]);
    }
    if (raw[CHAIN_SEEDS_KEY]) {
      await secureStorage.storeChainSeeds({
        ...raw[CHAIN_SEEDS_KEY],
        ...(await secureStorage.getChainSeeds()),
      });
    }

    if (rawConfig?.seedHash) {
      await secureStorage.storeSyncConfig({
        chainId: rawConfig.chainId || '',
        deviceId: rawConfig.deviceId || '',
        deviceName: rawConfig.deviceName || '',
        seedHash: rawConfig.seedHash,
        enabled: rawConfig.enabled || false,
      });
      const publicConfig = { ...rawConfig };
      delete publicConfig.seedHash;
      await chrome.storage.local.set({ [SYNC_CONFIG_KEY]: publicConfig });
    }

    await chrome.storage.local.remove([
      PASSKEY_STORAGE_KEY,
      TOTP_STORAGE_KEY,
      FOLDERS_STORAGE_KEY,
      SYNC_JOURNAL_KEY,
      CHAIN_SEEDS_KEY,
    ]);
    logger.info(
      `Migrated legacy cleartext vault into the encrypted store ` +
        `(${rawPasskeys.length} passkeys, ${rawTotp.length} TOTP); cleartext copies removed`
    );
  }

  /**
   * Give every passkey from before per-credential backup flags the flags it
   * was already being signed with, so a site that stored them sees no change.
   * Needs the vault readable, so it runs at start-up and again on unlock. A
   * no-op once every record carries flags.
   */
  private stampLegacyBackupFlags(): Promise<void> {
    return this.withVault(async () => {
      if ((await secureStorage.isSetup()) && !secureStorage.isStorageUnlocked()) return;
      const snapshot = await ensureBackupFlagsSnapshot();
      const { records, stamped } = stampLegacyBackupFlags(
        await this.loadPasskeys(StorageActivity.Maintenance),
        snapshot
      );
      if (stamped === 0) return;
      await this.savePasskeys(records, StorageActivity.Maintenance);
      logger.info(`Recorded pre-upgrade backup flags on ${stamped} passkeys`);
      await this.noteVaultChange();
    });
  }

  /** Flags for a passkey that has none of its own yet: what it was signed with before. */
  private async fallbackBackupFlags(): Promise<BackupFlags> {
    return (await loadBackupFlagsSnapshot()) ?? PRE_UPGRADE_BACKUP_FLAGS;
  }

  /** Whether this device is part of a sync chain, so a new passkey is already backed up. */
  private async isSyncConfigured(): Promise<boolean> {
    const config = (await chrome.storage.local.get(SYNC_CONFIG_KEY))[SYNC_CONFIG_KEY] as
      | SyncConfig
      | undefined;
    return Boolean(config?.enabled && config.chainId);
  }

  /**
   * Older builds also kept the sync seed in the cleartext `sync_devices` chain
   * record, and PIN setup never stripped it. Strip it once the encrypted sync
   * config is known to hold that seed, which needs the key, so stripping never
   * drops the only copy. When the record is for the device's current chain
   * and the encrypted config lacks the seed, the seed is moved there first.
   * A record for any other chain is left alone. Run inside a vault job, after
   * migrateLegacyRawStorage(); a no-op while locked or without a PIN.
   */
  private async stripCleartextChainSeed(): Promise<void> {
    if (!secureStorage.isStorageUnlocked()) return;
    const chain = (await chrome.storage.local.get(SYNC_DEVICES_KEY))[SYNC_DEVICES_KEY] as
      | SyncChain
      | null
      | undefined;
    if (!chain?.seedHash) return;

    const stored = await secureStorage.getSyncConfig();
    if (stored?.seedHash !== chain.seedHash) {
      const config = (await chrome.storage.local.get(SYNC_CONFIG_KEY))[SYNC_CONFIG_KEY] as
        | SyncConfig
        | undefined;
      const currentChain =
        !!config?.chainId &&
        config.chainId === chain.id &&
        !config.seedHash &&
        chain.seedHash.startsWith(chain.id);
      if (!currentChain) return;
      await secureStorage.storeSyncConfig({
        chainId: config.chainId,
        deviceId: config.deviceId || '',
        deviceName: config.deviceName || '',
        seedHash: chain.seedHash,
        enabled: config.enabled || false,
      });
    }

    const publicChain = { ...chain };
    delete publicChain.seedHash;
    await chrome.storage.local.set({ [SYNC_DEVICES_KEY]: publicChain });
    logger.info('Removed the cleartext sync seed from the chain record');
  }

  private async initialize(): Promise<void> {
    try {
      const saved = (await chrome.storage.local.get(SYNC_CONFIG_KEY))[SYNC_CONFIG_KEY];
      if (saved) {
        await chrome.storage.local.set({ [SYNC_CONFIG_KEY]: cleanSyncConfig(saved) });
      }
      await logger.init();
      logger.info('Background service initializing...');
      await removeStoredWebAuthnLog().catch((error) =>
        logger.error('Failed to remove the stored WebAuthn log:', error)
      );
      await this.sessionRestored;
      // A session that expired while the worker was stopped locks without an
      // auto-lock callback; the log goes with the unlock either way.
      if ((await secureStorage.isSetup()) && !secureStorage.isStorageUnlocked()) {
        await clearWebAuthnLog();
      }
      // Before anything else reads the Advanced toggles: from this build on
      // they only describe new passkeys, so record what they meant until now.
      await ensureBackupFlagsSnapshot();
      await this.stampLegacyBackupFlags();
      await this.withVault(() => this.repairStoredCredentialIds());
      await this.initializeSyncService();
      this.isInitialized = true;
      logger.info('Background service initialized successfully');
    } catch (error) {
      logger.error('Background service initialization failed:', error);
    }
  }

  /**
   * Resolve the sync seed. Once a PIN is set the seed lives only in the
   * encrypted store — raw `sync_config` keeps every other field so the sync UI
   * still works while locked, but the seed derives the chain keys and must not
   * sit in cleartext. A PIN'd vault can therefore only start sync while
   * unlocked, which is why the unlock handler re-runs initializeSyncService().
   */
  private async resolveSyncSeedHash(config: SyncConfig | undefined): Promise<string | null> {
    if (config?.seedHash) return config.seedHash;
    if (!secureStorage.isStorageUnlocked()) return null;
    const stored = (await secureStorage.getSyncConfig(StorageActivity.Maintenance)) as {
      seedHash?: string;
    } | null;
    return stored?.seedHash || null;
  }

  private async initializeSyncService(): Promise<void> {
    try {
      const configResult = await chrome.storage.local.get(SYNC_CONFIG_KEY);
      const config: SyncConfig = configResult[SYNC_CONFIG_KEY];
      const seedHash = await this.resolveSyncSeedHash(config);

      if (config?.enabled && config.chainId && config.deviceId && seedHash) {
        logger.info('Starting sync service...');
        await syncService.initialize(
          config.chainId,
          config.deviceId,
          seedHash,
          config.deviceName || undefined,
          this.syncVaultAdapter()
        );
        await this.updateSyncStatus({
          connectionStatus: syncService.getStatus().connected ? 'connected' : 'disconnected',
        });
        logger.info('Sync service started');
      }
      await this.startExtraSyncs();
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      logger.error('Failed to start sync service:', error);
      await this.updateSyncStatus({
        connectionStatus: 'error',
        lastError: message,
      });
    }
  }

  /**
   * Re-key passkeys imported with a Bitwarden-encoded credential ID (issue
   * #17). Runs at startup, on unlock and after every sync merge, because a
   * peer on an older build can still send them. Callers hold the vault lock.
   */
  private async repairStoredCredentialIds(): Promise<void> {
    if (!secureStorage.isStorageUnlocked() && (await secureStorage.isSetup())) return;
    const repair = repairCredentialIds(await this.loadPasskeys(StorageActivity.Maintenance));
    if (repair.deletions.length === 0) return;
    await this.recordDeletions(repair.deletions);
    await this.savePasskeys(repair.passkeys, StorageActivity.Maintenance);
    logger.info(`Re-keyed ${repair.deletions.length} passkeys with Bitwarden credential IDs`);
    await this.noteVaultChange();
  }

  private async loadDeletions(): Promise<SyncDeletion[]> {
    const data = await chrome.storage.local.get(SYNC_DELETIONS_KEY);
    return data[SYNC_DELETIONS_KEY] || [];
  }

  private async recordDeletions(entries: SyncDeletion[]): Promise<void> {
    await chrome.storage.local.set({
      [SYNC_DELETIONS_KEY]: mergeDeletions(await this.loadDeletions(), entries),
    });
  }

  private async readVaultSnapshot() {
    return {
      passkeys: (await this.loadPasskeys(StorageActivity.Maintenance)) as SyncPasskey[],
      totpEntries: (await loadTotpEntries(StorageActivity.Maintenance)) as SyncTotpEntry[],
      deletions: await this.loadDeletions(),
    };
  }

  /** Merge records and deletions from a peer. Callers hold the vault lock. */
  private async mergeVaultRecords(
    remotePasskeys: SyncPasskey[],
    remoteTotpEntries: SyncTotpEntry[],
    remoteDeletions: SyncDeletion[],
    order?: RecordOrder
  ): Promise<void> {
    // A peer on another build or platform can send a damaged record;
    // it must not stop the rest of its snapshot from merging.
    remotePasskeys = wellFormedRecords(remotePasskeys).filter(hasStringId);
    remoteTotpEntries = wellFormedRecords(remoteTotpEntries).filter(hasStringId);
    const deletions = mergeDeletions(await this.loadDeletions(), remoteDeletions);
    // Persist deletion records first, so interrupted merges cannot resurrect entries.
    await chrome.storage.local.set({ [SYNC_DELETIONS_KEY]: deletions });
    await this.savePasskeys(
      mergeRecords(
        await this.loadPasskeys(StorageActivity.Maintenance),
        remotePasskeys as StoredPasskey[],
        deletions,
        'passkey',
        order
      ),
      StorageActivity.Maintenance
    );
    await saveTotpEntries(
      mergeRecords(
        await loadTotpEntries(StorageActivity.Maintenance),
        remoteTotpEntries,
        deletions,
        'totp',
        order
      ),
      StorageActivity.Maintenance
    );
    await this.repairStoredCredentialIds();
  }

  // ==================== CHAINS ====================
  // The default chain is the one in sync_config; extra chains are listed in
  // sync_chains. Each chain carries only its scope of the vault (sync/chains.ts).

  private async loadExtraChains(): Promise<ExtraChain[]> {
    return readExtraChains((await chrome.storage.local.get(SYNC_CHAINS_KEY))[SYNC_CHAINS_KEY]);
  }

  /** The chains this device is on. A single-chain config reads as the default alone. */
  private async currentChains(): Promise<ChainSet> {
    const stored = await chrome.storage.local.get([SYNC_CONFIG_KEY, SYNC_CHAINS_KEY]);
    const config = stored[SYNC_CONFIG_KEY] as SyncConfig | undefined;
    const defaultId = config?.enabled && config.chainId ? config.chainId : null;
    return chainSet(defaultId, readExtraChains(stored[SYNC_CHAINS_KEY]));
  }

  private async loadShares(): Promise<ShareState> {
    return readShares((await chrome.storage.local.get(SHARES_STORAGE_KEY))[SHARES_STORAGE_KEY]);
  }

  private async saveShares(next: ShareState, previous: ShareState): Promise<void> {
    if (JSON.stringify(next) !== JSON.stringify(previous)) {
      await chrome.storage.local.set({ [SHARES_STORAGE_KEY]: next });
    }
  }

  /** What `chainId` carries, as a v5 snapshot. Callers hold the vault lock. */
  private async chainContents(chainId: string): Promise<VaultContentsV5> {
    const vault = {
      ...(await this.readVaultSnapshot()),
      folders: await loadFolders(StorageActivity.Maintenance),
    };
    const shares = await this.loadShares();
    const out = scopeOutgoing(vault, shares, await this.currentChains(), chainId);
    await this.saveShares(out.shares, shares);
    return out.contents as VaultContentsV5;
  }

  /** Merge a snapshot from `chainId`, within what that chain may change here. Callers hold the vault lock. */
  private async mergeChainContents(
    chainId: string,
    remote: VaultContentsV5,
    order?: RecordOrder
  ): Promise<void> {
    const shares = await this.loadShares();
    const local = {
      passkeys: await this.loadPasskeys(StorageActivity.Maintenance),
      totpEntries: await loadTotpEntries(StorageActivity.Maintenance),
      folders: await loadFolders(StorageActivity.Maintenance),
    };
    const incoming = {
      ...remote,
      passkeys: wellFormedRecords(remote.passkeys).filter(hasStringId),
      totpEntries: wellFormedRecords(remote.totpEntries).filter(hasStringId),
      deletions: Array.isArray(remote.deletions) ? remote.deletions : [],
    };
    const scoped = scopeIncoming(local, incoming, shares, await this.currentChains(), chainId);
    await this.saveShares(scoped.shares, shares);
    await this.mergeVaultRecords(
      scoped.passkeys as SyncPasskey[],
      scoped.totpEntries as SyncTotpEntry[],
      scoped.deletions,
      order
    );
    if (scoped.folders.folders.length > 0 || scoped.folders.memberships.length > 0) {
      const merged = mergeFolderState(
        await loadFolders(StorageActivity.Maintenance),
        scoped.folders
      );
      await saveFolders(merged, StorageActivity.Maintenance);
    }

    // Unshared from this chain and carried by no other: drop the local copy, not delete it.
    if (scoped.drop.length > 0) {
      const dropped = new Set(scoped.drop.map((item) => `${item.kind}:${item.id}`));
      const passkeys = await this.loadPasskeys(StorageActivity.Maintenance);
      await this.savePasskeys(
        passkeys.filter((record) => !dropped.has(`passkey:${record.id}`)),
        StorageActivity.Maintenance
      );
      const totpEntries = await loadTotpEntries(StorageActivity.Maintenance);
      await saveTotpEntries(
        totpEntries.filter((entry) => !dropped.has(`totp:${entry.id}`)),
        StorageActivity.Maintenance
      );
    }
    // Bridged collections move on to the other chains.
    this.nudgeChains(chainId);
  }

  /** Republish on every running chain but `except`; each skips an unchanged snapshot. */
  private nudgeChains(except?: string): void {
    for (const service of [syncService, ...this.extraSyncs.values()]) {
      const status = service.getStatus();
      if (!status.connected || status.chainId === except) {
        continue;
      }
      void service
        .broadcastPasskeyUpdate([], [])
        .catch((error) => logger.error('Failed to republish a chain:', error));
    }
  }

  /**
   * Vault access for one chain's sync service: the default chain when
   * `extraChainId` is absent. v4 (default chain only) and v5 both see only
   * what the chain carries.
   */
  private syncVaultAdapter(extraChainId?: string): SyncVaultAdapter {
    const chainOf = async (): Promise<string | null> =>
      extraChainId ?? (await this.currentChains()).defaultId;
    const contents = async (): Promise<VaultContentsV5> => {
      const chainId = await chainOf();
      if (chainId) {
        return this.chainContents(chainId);
      }
      const folders = await loadFolders(StorageActivity.Maintenance);
      return { ...(await this.readVaultSnapshot()), folders } as VaultContentsV5;
    };
    const merge = async (remote: VaultContentsV5, order?: RecordOrder) => {
      const chainId = await chainOf();
      if (chainId) {
        return this.mergeChainContents(chainId, remote, order);
      }
      await this.mergeVaultRecords(
        remote.passkeys as SyncPasskey[],
        remote.totpEntries as SyncTotpEntry[],
        remote.deletions,
        order
      );
    };
    const snapshot = async () => {
      const { passkeys, totpEntries, deletions } = await contents();
      return {
        passkeys: passkeys as SyncPasskey[],
        totpEntries: totpEntries as SyncTotpEntry[],
        deletions,
      };
    };

    const adapter: SyncVaultAdapter = {
      getSnapshot: () => this.withVault(snapshot),
      onPublished: (published) =>
        this.withVault(async () => {
          if (JSON.stringify(await snapshot()) !== JSON.stringify(published)) {
            return;
          }
          if (extraChainId) {
            this.extraPublished.set(extraChainId, Date.now());
            return;
          }
          // A relay accepted the snapshot, also when the socket reconnected
          // on its own after triggerSync had reported it disconnected.
          await this.updateSyncStatus({
            lastSyncSuccess: Date.now(),
            pendingChanges: 0,
            syncedPasskeyCount: published.passkeys.length,
            connectionStatus: 'connected',
            lastError: null,
          });
        }),
      mergeRemote: (
        remotePasskeys,
        remoteTotpEntries,
        sourceDeviceId,
        remoteDeletions = [],
        order
      ) =>
        this.withVault(async () => {
          void sourceDeviceId;
          const remote = {
            passkeys: remotePasskeys,
            totpEntries: remoteTotpEntries,
            deletions: remoteDeletions,
            folders: EMPTY_FOLDERS,
          };
          await merge(remote as VaultContentsV5, order);
        }),
      contents: () => this.withVault(contents),
      mergeContents: (remote, from, order) => this.withVault(() => merge(remote, order)),
    };
    if (!extraChainId) {
      adapter.loadJournal = () => loadSyncJournal();
      adapter.saveJournal = (record) => this.withVault(() => saveSyncJournal(record));
    }
    return adapter;
  }

  private setupMessageHandlers(): void {
    chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
      this.handleMessage(message, sendResponse, sender);
      return true;
    });
  }

  private async handleMessage(
    message: ExtensionMessage,
    sendResponse: (response?: unknown) => void,
    sender: chrome.runtime.MessageSender
  ): Promise<void> {
    try {
      const response = await this.routeMessage(message, sender);
      sendResponse(response);
    } catch (error: unknown) {
      const message_str = error instanceof Error ? error.message : String(error);
      const code = error instanceof VaultLockedError ? error.code : undefined;
      // A locked vault is a normal state that the caller handles, not an
      // error for chrome://extensions to list against the extension.
      if (!code) {
        console.error('Message handling error:', error);
      }
      sendResponse({ success: false, error: message_str, ...(code && { code }) });
    }
  }

  private async routeMessage(
    received: ExtensionMessage,
    sender: chrome.runtime.MessageSender
  ): Promise<unknown> {
    await this.sessionRestored;
    // The dialog page is an extension page that web pages embed, so it gets
    // the dialog messages and nothing else an extension page could ask for.
    if (isVaultDialogSender(sender, chrome.runtime.id)) {
      return this.dialogs.handleDialogMessage(received as unknown as MessagePayload, sender);
    }
    const message = isExtensionPage(sender) ? received : await bindToWebPage(received, sender);
    const { type } = message;
    if (type === DIALOG_MESSAGES.OPEN) {
      return this.dialogs.open(message, sender);
    }
    if (type === DIALOG_MESSAGES.LAUNCH) {
      return this.dialogs.launch(message);
    }
    if (type === DIALOG_MESSAGES.CANCEL) {
      return this.dialogs.cancel(message);
    }

    const lockedTypes = new Set([
      'CREATE_PASSKEY',
      'DISCARD_REGISTRATION',
      'GET_PASSKEY',
      'RETRIEVE_PASSKEY',
      'LIST_PASSKEYS',
      'GET_PASSKEYS',
      'DELETE_PASSKEY',
      'SET_PASSKEY_BACKUP',
      'ENCRYPT_BACKUP',
      'LIST_TOTP_ENTRIES',
      'ADD_TOTP_ENTRY',
      'DELETE_TOTP_ENTRY',
      'GENERATE_TOTP_CODE',
      'NEXT_HOTP_CODE',
      'IMPORT_VAULT',
      'EXPORT_VAULT',
      'CLEAR_VAULT',
      'FACTORY_RESET',
      'CHANGE_MASTER_PASSWORD',
      'REMOVE_MASTER_PASSWORD',
      // Which sites were signed in to, and with which passkey.
      'GET_WEBAUTHN_LOG',
      'LIST_FOLDERS',
      'EDIT_FOLDERS',
      'SYNC_V5_ACTION',
    ]);
    const upgradeBlockedTypes = new Set([
      'CREATE_PASSKEY',
      'DELETE_PASSKEY',
      'SET_PASSKEY_BACKUP',
      'ADD_TOTP_ENTRY',
      'DELETE_TOTP_ENTRY',
      'IMPORT_VAULT',
      'CLEAR_VAULT',
      'FACTORY_RESET',
      'CHANGE_MASTER_PASSWORD',
      'REMOVE_MASTER_PASSWORD',
    ]);
    if (
      lockedTypes.has(type) &&
      (await secureStorage.isSetup()) &&
      !secureStorage.isStorageUnlocked()
    ) {
      throw new VaultLockedError();
    }
    if (upgradeBlockedTypes.has(type) && (await this.isUpgradeBackupRequired())) {
      throw new Error('Export an encrypted backup before changing this upgraded vault.');
    }
    // A web page signs only with the passkey the user picked in the vault's
    // dialog, and creates one only when the user confirmed it there, for
    // the request they approved.
    if (message.requester && type === 'GET_PASSKEY') {
      const approval = await this.dialogs.consumeApproval(message, 'get');
      message.payload = {
        ...message.payload,
        selectedPasskeyId: approval.passkeyId,
        switchBackup: approval.switchBackup,
      };
    } else if (type === 'GET_PASSKEY' && message.payload) {
      // Only the dialog can ask for the switch.
      message.payload = { ...message.payload, switchBackup: false };
    }
    if (message.requester && type === 'CREATE_PASSKEY') {
      await this.dialogs.consumeApproval(message, 'create');
    }

    // Serialize read/modify/write operations. Lookups and relay waits stay independent.
    const mutations = new Set([
      'CREATE_PASSKEY',
      'DISCARD_REGISTRATION',
      'GET_PASSKEY',
      'DELETE_PASSKEY',
      'SET_PASSKEY_BACKUP',
      'ADD_TOTP_ENTRY',
      'DELETE_TOTP_ENTRY',
      'GENERATE_TOTP_CODE',
      'NEXT_HOTP_CODE',
      'IMPORT_VAULT',
      'CLEAR_VAULT',
      'EDIT_FOLDERS',
      'FACTORY_RESET',
      'SETUP_MASTER_PASSWORD',
      'LOCK_SECURE_STORAGE',
      'RECONCILE_STORAGE',
      'CHANGE_MASTER_PASSWORD',
      'REMOVE_MASTER_PASSWORD',
    ]);
    if (mutations.has(type)) {
      return this.withVault(() => this.dispatchMessage(message));
    }
    return this.dispatchMessage(message);
  }

  private async dispatchMessage(message: ExtensionMessage): Promise<unknown> {
    const { type, payload } = message;
    switch (type) {
      case 'CREATE_PASSKEY':
        return this.handleCreatePasskey(payload || {}, message.requestId, message.requester);
      case 'DISCARD_REGISTRATION':
        return this.handleDiscardRegistration(message.requestId, message.requester);
      case 'GET_PASSKEY':
        return this.handleGetPasskey(payload || {});
      case 'RETRIEVE_PASSKEY':
        return this.handleRetrievePasskey(payload || {});
      case 'LIST_PASSKEYS':
      case 'GET_PASSKEYS':
        return this.handleListPasskeys();
      case 'CHECK_RP_ID':
        return this.handleCheckRpId(payload || {});
      case 'NEEDS_SITE_ICON':
        return this.handleNeedsSiteIcon(payload || {});
      case 'SAVE_SITE_ICON':
        return this.handleSaveSiteIcon(payload || {});
      case 'DELETE_PASSKEY':
        return this.handleDeletePasskey(payload || {});
      case 'SET_PASSKEY_BACKUP':
        return this.handleSetPasskeyBackup(payload || {});
      case 'ENCRYPT_BACKUP':
        return this.handleEncryptBackup(payload as { data: string; password: string });
      case 'LIST_TOTP_ENTRIES':
        return this.handleListTotpEntries();
      case 'ADD_TOTP_ENTRY':
        return this.handleAddTotpEntry(payload || {});
      case 'DELETE_TOTP_ENTRY':
        return this.handleDeleteTotpEntry(payload || {});
      case 'GENERATE_TOTP_CODE':
        return this.handleGenerateTotpCode(payload || {});
      case 'NEXT_HOTP_CODE':
        return this.handleNextHotpCode(payload || {});
      case 'IMPORT_VAULT':
        return this.handleImportVault(payload || {});
      case 'EXPORT_VAULT':
        return this.handleExportVault();
      case 'CLEAR_VAULT':
        return this.handleClearVault();
      case 'LIST_FOLDERS':
        return this.handleListFolders();
      case 'EDIT_FOLDERS':
        return this.handleEditFolders(payload || {});
      case 'FACTORY_RESET':
        return this.handleFactoryReset();
      case 'GET_UPGRADE_BACKUP_STATUS':
        return this.handleUpgradeBackupStatus();
      case 'COMPLETE_UPGRADE_BACKUP':
        return this.handleCompleteUpgradeBackup();
      case 'DECRYPT_BACKUP':
        return this.handleDecryptBackup(
          payload as { data: string; iv: string; salt: string; password: string; kdf?: unknown }
        );
      case 'ACTIVATE_UI':
        return { success: true, message: 'Activate UI placeholder' };
      case 'CREATE_SYNC_CHAIN':
        return this.createSyncChain(message.deviceName || '', message.wordCount || 12);
      case 'JOIN_SYNC_CHAIN':
        return this.joinSyncChain(message.deviceName || '', message.mnemonic || '');
      case 'LEAVE_SYNC_CHAIN':
        return this.leaveSyncChain();
      case 'GET_SYNC_CHAINS':
        return this.getSyncChains();
      case 'CREATE_EXTRA_CHAIN':
        return this.addExtraChain(payload || {}, ChainOrigin.Created);
      case 'JOIN_EXTRA_CHAIN':
        return this.addExtraChain(payload || {}, ChainOrigin.Joined);
      case 'LEAVE_EXTRA_CHAIN':
        return this.leaveExtraChain(payload || {});
      case 'BIND_COLLECTION':
        return this.bindCollectionTo(payload || {});
      case 'GET_SYNC_CHAIN_INFO':
        return this.getSyncChainInfo();
      case 'REMOVE_SYNC_DEVICE':
        return this.removeSyncDevice(message.deviceId || '');
      case 'GET_SYNC_STATUS':
        return this.getSyncStatus();
      case 'GET_SYNC_V5_INFO':
        return this.getSyncV5Info();
      case 'SYNC_V5_ACTION':
        return this.syncV5Action(payload || {});
      case 'GET_SYNC_MONITOR':
        return this.getSyncMonitor();
      case 'DISMISS_SYNC_ALERTS':
        return this.dismissSyncAlerts();
      case 'TRIGGER_SYNC':
        return this.handleTriggerSync();
      case 'GET_SYNC_DEBUG_INFO':
        return this.getSyncDebugInfo();
      case 'GET_SYNC_DEBUG_LOGS':
        return this.getSyncDebugLogs();
      case 'CLEAR_SYNC_DEBUG_LOGS':
        return this.clearSyncDebugLogs();
      case 'SETUP_MASTER_PASSWORD':
        return this.handleSetupMasterPassword(payload as { password: string });
      case 'UNLOCK_SECURE_STORAGE':
        return this.handleUnlockSecureStorage(payload as { password: string });
      case 'LOCK_SECURE_STORAGE':
        return this.handleLockSecureStorage();
      case 'IS_SECURE_STORAGE_UNLOCKED':
        return this.handleIsSecureStorageUnlocked();
      case 'RECONCILE_STORAGE':
        return this.handleReconcileStorage();
      case 'CHANGE_MASTER_PASSWORD':
        return this.handleChangeMasterPassword(
          payload as { currentPassword: string; newPassword: string }
        );
      case 'REMOVE_MASTER_PASSWORD':
        return this.handleRemoveMasterPassword(payload as { currentPassword: string });
      case 'SET_DEBUG_LOGGING':
        return this.handleSetDebugLogging(payload as { enabled: boolean });
      case 'GET_DEBUG_LOGGING':
        return this.handleGetDebugLogging();
      case 'GET_WEBAUTHN_FLAGS':
        return this.handleGetWebAuthnFlags();
      case 'SET_WEBAUTHN_FLAGS':
        return this.handleSetWebAuthnFlags(payload as { flags: unknown });
      case 'SET_AUTO_LOCK_TIMEOUT':
        return this.handleSetAutoLockTimeout(payload as { minutes: number });
      case 'GET_WEBAUTHN_LOG':
        return this.handleGetWebAuthnLog();
      case 'CLEAR_WEBAUTHN_LOG':
        return this.handleClearWebAuthnLog();
      default:
        throw new Error(`Unknown message type: ${type}`);
    }
  }

  private setupLifecycleHandlers(): void {
    chrome.runtime.onInstalled.addListener((details) => {
      logger.info('Extension installed', details);
      if (details.reason === 'install') {
        logger.info('First-time installation');
      } else if (details.reason === 'update') {
        logger.info('Extension updated');
        void this.requireUpgradeBackupIfNeeded(details.previousVersion);
      }
    });
    chrome.runtime.onStartup.addListener(() => {
      logger.info('Extension startup');
    });
    chrome.runtime.onSuspend.addListener(() => {
      logger.info('Extension suspending');
    });
    chrome.alarms?.onAlarm.addListener((alarm) => {
      if (alarm.name !== AUTO_LOCK_ALARM) return;
      void this.sessionRestored.then(() => secureStorage.lockIfIdle());
    });
  }

  private async requireUpgradeBackupIfNeeded(previousVersion?: string): Promise<void> {
    if (!previousVersion || !this.isVersionBefore(previousVersion, '0.9.5')) return;
    if (!(await secureStorage.isSetup())) return;
    const legacy = await chrome.storage.local.get([PASSKEY_STORAGE_KEY, TOTP_STORAGE_KEY]);
    if ((legacy[PASSKEY_STORAGE_KEY] || []).length || (legacy[TOTP_STORAGE_KEY] || []).length) {
      await chrome.storage.local.set({ [UPGRADE_BACKUP_REQUIRED_KEY]: true });
    }
  }

  private isVersionBefore(version: string, target: string): boolean {
    const parse = (value: string) => value.split('.').map((part) => Number.parseInt(part, 10) || 0);
    const current = parse(version);
    const expected = parse(target);
    for (let index = 0; index < Math.max(current.length, expected.length); index += 1) {
      const delta = (current[index] || 0) - (expected[index] || 0);
      if (delta !== 0) return delta < 0;
    }
    return false;
  }

  // ==================== PASSKEY OPERATIONS ====================

  private async handleCreatePasskey(
    payload: MessagePayload,
    requestId?: string,
    requester?: string
  ): Promise<unknown> {
    try {
      const options = payload.publicKey as Record<string, unknown> | undefined;
      const origin = payload.origin as string | undefined;
      const challenge = options?.challenge;
      const user = options?.user as Record<string, unknown> | undefined;
      const rpId =
        (options?.rpId as string) ||
        (options?.rp as Record<string, string> | undefined)?.id ||
        (origin ? new URL(origin).hostname : 'localhost');

      logger.debug('Creating passkey for', rpId, 'user:', (user?.name as string) || 'unknown');

      // The content script hands these to the browser; refuse here too rather
      // than mint a key type the relying party did not offer.
      const flagSettings = await loadWebAuthnFlags();
      const algorithm = pickAlgorithm(options?.pubKeyCredParams, flagSettings.mlDsa);
      if (algorithm === null) {
        return {
          success: false,
          error: 'None of the requested algorithms is supported',
          name: 'NotSupportedError',
        };
      }

      // Refuse only a credential the RP says this account already has. A site
      // can hold several accounts, and an account several passkeys.
      const excluded = new Set(
        ((options?.excludeCredentials as Array<{ id?: unknown }> | undefined) || [])
          .map((credential) =>
            typeof credential?.id === 'string' ? toBase64Url(credential.id) : ''
          )
          .filter(Boolean)
      );
      const existingPasskeys = await this.loadPasskeys();
      const existingPasskey = existingPasskeys.find(
        (p) => p.rpId === rpId && excluded.has(toBase64Url(p.credentialId || p.id))
      );

      if (existingPasskey) {
        logger.debug('Passkey already registered with', rpId);
        // The page shows this message as is (Teleport does), so say what to
        // do. It learns nothing new: InvalidStateError already tells it the
        // authenticator holds one of the credentials it excluded.
        return {
          success: false,
          error:
            'Fenko Vault already holds a passkey for this account on this site. ' +
            'Remove that passkey from your account on this site before adding a new one.',
          name: 'InvalidStateError',
          existingCredentialId: existingPasskey.id,
          flagsMayMismatch: backupFlagsMayMismatch(existingPasskey),
        };
      }

      const credentialId = new Uint8Array(16);
      crypto.getRandomValues(credentialId);
      const credentialIdBase64 = arrayBufferToBase64URL(credentialId.buffer as ArrayBuffer);

      const key = await generatePasskeyKey(algorithm);

      const prfKeyBytes = crypto.getRandomValues(new Uint8Array(32));
      const prfKeyBase64 = arrayBufferToBase64URL(prfKeyBytes.buffer);

      const extensions = options?.extensions as Record<string, unknown> | undefined;
      const prfEvalInput = selectPrfEval(usablePrfInput(extensions, 'create'), credentialIdBase64);
      const prfResults = prfEvalInput
        ? await computePrfResults(prfKeyBytes.buffer, prfEvalInput)
        : null;
      // SECURITY: the PRF/hmac-secret output is a client-only secret. It is
      // returned to the page via clientExtensionResults (below), but must NOT
      // be embedded in authenticatorData, which is forwarded to the RP server.
      const clientExtensionResults = buildClientExtensionResults(extensions, 'create', prfResults);

      const clientDataJSONBytes = new TextEncoder().encode(
        serializeClientData({
          type: 'webauthn.create',
          challenge: challenge as string,
          origin: origin as string,
          ...callerFrame(payload),
        })
      );

      // Fixed for the life of the credential: the site may store BE and
      // reject any later sign-in that disagrees.
      const backupFlags = normalizeBackupFlags(
        flagSettings.backupEligible,
        flagSettings.backupState || (await this.isSyncConfigured())
      );
      const authenticatorData = await createAuthenticatorData(
        rpId,
        credentialId,
        null,
        true,
        0,
        null,
        { ...toAuthenticatorDataOptions(flagSettings, backupFlags), cosePublicKey: key.cose }
      );

      const attestationObject = createAttestationObjectNone(authenticatorData);

      const passkeys = await this.loadPasskeys();

      const userId = user?.id;
      passkeys.push({
        id: credentialIdBase64,
        credentialId: credentialIdBase64,
        type: 'public-key',
        rpId,
        origin: origin || '',
        user: {
          id:
            userId != null
              ? userId instanceof ArrayBuffer
                ? arrayBufferToBase64URL(userId)
                : String(userId)
              : null,
          name: (user?.name as string) || '',
          displayName: (user?.displayName as string) || '',
        },
        privateKey: key.privateKey,
        publicKey: key.publicKey,
        createdAt: Date.now(),
        counter: 0,
        prfKey: prfKeyBase64,
        algorithm: key.algorithm,
        ...withBackupFlags({}, backupFlags, 'created'),
      });

      await this.savePasskeys(passkeys);
      logger.debug('Created and stored passkey', credentialIdBase64);
      if (requestId && requester) {
        this.rememberRegistration(requestId, requester, credentialIdBase64);
      }

      this.logWebAuthn('CREATE', 'info', `Created passkey for ${rpId}`, {
        rpId,
        credentialId: credentialIdBase64,
      });
      this.logSync('PASSKEY_CREATED', { id: credentialIdBase64, rpId });
      await this.noteVaultChange();

      const rawIdBase64 = base64urlToBase64(credentialIdBase64);
      const clientDataJSONBase64 = arrayBufferToBase64(clientDataJSONBytes.buffer);
      const attestationObjectBase64 = arrayBufferToBase64(attestationObject);

      return {
        success: true,
        credential: {
          id: credentialIdBase64,
          rawId: rawIdBase64,
          type: 'public-key',
          response: {
            clientDataJSON: clientDataJSONBase64,
            attestationObject: attestationObjectBase64,
            authenticatorData: arrayBufferToBase64(authenticatorData),
            publicKey: arrayBufferToBase64(key.spki),
            publicKeyAlgorithm: key.algorithm,
            transports: transportsFor(flagSettings.attachment),
          },
          authenticatorAttachment: flagSettings.attachment,
          clientExtensionResults,
        },
      };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      logger.error('Error creating passkey:', error);
      return { success: false, error: message };
    }
  }

  private async handleGetPasskey(payload: MessagePayload): Promise<unknown> {
    try {
      const options = payload.publicKey as Record<string, unknown> | undefined;
      const origin = payload.origin as string | undefined;
      const selectedPasskeyId = payload.selectedPasskeyId as string | undefined;
      const challenge = options?.challenge;
      const rpId = (options?.rpId as string) || (origin ? new URL(origin).hostname : 'localhost');

      logger.debug('Getting passkey for', rpId, 'selectedId:', selectedPasskeyId);

      const passkeys = await this.loadPasskeys();
      const matchingPasskeys = passkeys.filter((p) => p.rpId === rpId);

      if (matchingPasskeys.length === 0) {
        logger.debug('No passkeys found for', rpId);
        return {
          success: false,
          error: 'No passkeys found for this site',
          name: 'NotAllowedError',
        };
      }

      let passkey: StoredPasskey | undefined;
      if (selectedPasskeyId) {
        passkey = matchingPasskeys.find((p) => p.id === selectedPasskeyId);
        if (!passkey) {
          logger.debug('Selected passkey not found:', selectedPasskeyId);
          return { success: false, error: 'Selected passkey not found', name: 'NotAllowedError' };
        }
      } else {
        passkey = matchingPasskeys[0];
      }

      logger.debug('Using passkey', passkey.id, 'for signing');

      // A key type this build cannot sign with (from a newer device) is
      // refused before anything changes, never signed as ES256.
      if (!isSupportedAlgorithm(passkeyAlgorithm(passkey))) {
        return {
          success: false,
          error: 'This passkey uses a key type this version cannot sign with',
          name: 'NotSupportedError',
        };
      }

      const clientDataJSONBytes = new TextEncoder().encode(
        serializeClientData({
          type: 'webauthn.get',
          challenge: challenge as string,
          origin: origin as string,
          ...callerFrame(payload),
        })
      );

      const extensions = options?.extensions as Record<string, unknown> | undefined;
      const prfEvalInput = selectPrfEval(usablePrfInput(extensions, 'get'), passkey.id);
      const prfKeyBuffer = await getOrCreatePrfKey(passkey);
      const prfResults = prfEvalInput ? await computePrfResults(prfKeyBuffer, prfEvalInput) : null;
      // SECURITY: keep the PRF secret out of the RP-bound authenticatorData;
      // it is returned only via clientExtensionResults.
      const clientExtensionResults = buildClientExtensionResults(extensions, 'get', prfResults);

      const flagSettings = await loadWebAuthnFlags();
      passkey.counter = (passkey.counter || 0) + 1;
      // A synced credential lives on several devices, each with its own
      // counter, which looks like a cloned authenticator to an RP doing clone
      // detection. Sending zero is what platform passkey providers do; the
      // stored counter keeps moving either way so the UI still shows use.
      const reportedCounter = flagSettings.signCounter === 'zero' ? 0 : passkey.counter;
      let backupFlags = backupFlagsOf(passkey, await this.fallbackBackupFlags());
      // The user asked, in the picker, to retry with the other synced
      // setting. It is kept, as if set from the popup: if the site takes it,
      // it is the right one.
      const switchedBackup = payload.switchBackup === true;
      if (switchedBackup) {
        const synced = !backupFlags.backupEligible;
        backupFlags = normalizeBackupFlags(synced, synced);
        passkey = {
          ...withBackupFlags(passkey, backupFlags, 'manual'),
          updatedAt: Math.max(Date.now(), (passkey.updatedAt ?? passkey.createdAt) + 1),
        };
        this.logWebAuthn(
          'BACKUP',
          'info',
          `Marked passkey for ${rpId} as ${synced ? 'synced' : 'device-bound'} on retry`,
          { rpId, credentialId: passkey.id }
        );
      }
      const authenticatorData = await createAuthenticatorData(
        rpId,
        null,
        null,
        false,
        reportedCounter,
        null,
        toAuthenticatorDataOptions(flagSettings, backupFlags)
      );

      const clientDataHash = await crypto.subtle.digest('SHA-256', clientDataJSONBytes.buffer);
      const authenticatorDataBytes = new Uint8Array(authenticatorData);
      const signatureBase = new Uint8Array(
        authenticatorDataBytes.length + clientDataHash.byteLength
      );
      signatureBase.set(authenticatorDataBytes, 0);
      signatureBase.set(new Uint8Array(clientDataHash), authenticatorDataBytes.length);

      const signature = await signWithPasskey(passkey, signatureBase);

      const index = passkeys.findIndex((p) => p.id === passkey!.id);
      if (index >= 0) {
        passkeys[index] = passkey;
        await this.savePasskeys(passkeys);
        if (switchedBackup) await this.noteVaultChange();
      }
      await noteSignIn(passkey.id, rpId).catch((error) => {
        logger.warn('Could not record the sign-in for a retry offer', error);
      });

      logger.debug('Signed assertion for', passkey.id);

      const rawIdBase64 = base64urlToBase64(passkey.id);
      const clientDataJSONBase64 = arrayBufferToBase64(clientDataJSONBytes.buffer);
      const authenticatorDataBase64 = arrayBufferToBase64(authenticatorData);
      const signatureBase64 = arrayBufferToBase64(signature);
      const userHandleBase64 = passkey.user?.id
        ? typeof passkey.user.id === 'string'
          ? base64urlToBase64(passkey.user.id)
          : null
        : null;

      this.logWebAuthn('GET', 'info', `Signed assertion for ${rpId}`, {
        rpId,
        credentialId: passkey.id,
        backupEligible: backupFlags.backupEligible,
        backupState: backupFlags.backupState,
      });

      return {
        success: true,
        credential: {
          id: passkey.id,
          rawId: rawIdBase64,
          type: 'public-key',
          response: {
            clientDataJSON: clientDataJSONBase64,
            authenticatorData: authenticatorDataBase64,
            signature: signatureBase64,
            userHandle: userHandleBase64,
          },
          authenticatorAttachment: flagSettings.attachment,
          clientExtensionResults,
        },
        // For the content script's notice only; it never reaches the page.
        flagsMayMismatch: backupFlagsMayMismatch(passkey),
      };
    } catch (error: unknown) {
      let errorMessage = 'Unknown error';
      if (error instanceof Error) {
        errorMessage = error.message;
      } else if (error instanceof DOMException) {
        errorMessage = error.message || error.name || 'DOMException';
      } else if (typeof error === 'string') {
        errorMessage = error;
      }
      logger.error('Error getting passkey:', error);
      return { success: false, error: errorMessage };
    }
  }

  private rememberRegistration(requestId: string, requester: string, credentialId: string): void {
    const now = Date.now();
    for (const [id, entry] of this.recentRegistrations) {
      if (now - entry.at > REGISTRATION_UNDO_MS) this.recentRegistrations.delete(id);
    }
    this.recentRegistrations.set(requestId, { requester, credentialId, at: now });
  }

  /**
   * Take back a passkey made for a page that stopped waiting for it (it
   * aborted, or its request timed out) before the credential reached it.
   * The site never registered that passkey, so keeping it would leave the
   * user a passkey that cannot sign in. Only the tab, frame and origin the
   * passkey was made for can take it back, and only for a little while.
   */
  private async handleDiscardRegistration(
    requestId: string | undefined,
    requester: string | undefined
  ): Promise<unknown> {
    const entry = requestId ? this.recentRegistrations.get(requestId) : undefined;
    if (!entry || entry.requester !== requester || Date.now() - entry.at > REGISTRATION_UNDO_MS) {
      return { success: false, error: 'Nothing to discard' };
    }
    this.recentRegistrations.delete(requestId!);
    const passkeys = await this.loadPasskeys();
    const kept = passkeys.filter((p) => p.credentialId !== entry.credentialId);
    if (kept.length === passkeys.length) {
      return { success: false, error: 'Nothing to discard' };
    }
    // A sync may already have sent it to other devices.
    await this.recordDeletions([
      { kind: 'passkey', id: entry.credentialId, deletedAt: Date.now() },
    ]);
    await this.savePasskeys(kept);
    logger.debug('Discarded a passkey the page stopped waiting for', entry.credentialId);
    await this.noteVaultChange();
    return { success: true };
  }

  private async handleRetrievePasskey(payload: MessagePayload): Promise<unknown> {
    try {
      const publicKey = payload.publicKey as Record<string, string> | undefined;
      const origin = payload.origin as string | undefined;
      const rpId = publicKey?.rpId || (origin ? new URL(origin).hostname : null);
      if (!rpId) return { success: false, error: 'No rpId provided' };

      const passkeys = await this.loadPasskeys();
      const matchingPasskeys = passkeys.filter((p) => p.rpId === rpId);

      logger.debug('Found', matchingPasskeys.length, 'passkeys for', rpId);
      return { success: true, passkeys: matchingPasskeys, count: matchingPasskeys.length, rpId };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      logger.error('Error retrieving passkey:', error);
      return { success: false, error: message };
    }
  }

  private async handleListPasskeys(): Promise<unknown> {
    try {
      const passkeys = await this.loadPasskeys();
      return { success: true, passkeys, count: passkeys.length };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }

  /**
   * Whether the requesting page may use an RP ID: the content script asks
   * before it offers the vault, and leaves the request to the browser when
   * the answer is no. Opening the vault's dialog and CREATE_PASSKEY check
   * again.
   */
  private async handleCheckRpId(payload: MessagePayload): Promise<unknown> {
    const rpId = typeof payload.rpId === 'string' ? payload.rpId : '';
    const origin = typeof payload.origin === 'string' ? payload.origin : '';
    return { allowed: await mayUseRpId(rpId, origin) };
  }

  private async handleNeedsSiteIcon(payload: MessagePayload): Promise<unknown> {
    const rpId = typeof payload.rpId === 'string' ? payload.rpId : '';
    return { needed: await needsSiteIcon(rpId) };
  }

  // Decoding happens here rather than in the content script: the worker has no
  // page DOM to be tricked by, and OffscreenCanvas re-encoding is what makes
  // site-supplied bytes safe to keep.
  private async handleSaveSiteIcon(payload: MessagePayload): Promise<unknown> {
    const rpId = typeof payload.rpId === 'string' ? payload.rpId : '';
    const saved = await saveSiteIcon(rpId, payload.data, payload.mimeType);
    return { success: saved };
  }

  /**
   * The user's answer to "is this a synced passkey?" for one credential. Sets
   * both flags together, the way syncing managers report them, and marks the
   * choice as the user's so later imports leave it alone.
   */
  private async handleSetPasskeyBackup(payload: MessagePayload): Promise<unknown> {
    try {
      const credentialId = payload.credentialId as string | undefined;
      if (!credentialId || typeof payload.synced !== 'boolean') {
        return { success: false, error: 'credentialId and synced are required' };
      }
      const synced = payload.synced;
      const passkeys = await this.loadPasskeys();
      const index = passkeys.findIndex(
        (p) => p.id === credentialId || p.credentialId === credentialId
      );
      if (index < 0) return { success: false, error: 'Passkey not found' };

      const current = passkeys[index];
      const flags = normalizeBackupFlags(synced, synced);
      passkeys[index] = stampEdit(withBackupFlags(current, flags, 'manual'));
      await this.savePasskeys(passkeys);
      this.logWebAuthn(
        'BACKUP',
        'info',
        `Marked passkey for ${current.rpId} as ${synced ? 'synced' : 'device-bound'}`,
        { rpId: current.rpId, credentialId: current.id }
      );
      await this.noteVaultChange();
      const { backupEligible, backupState, backupSource, updatedAt } = passkeys[index];
      return { success: true, passkey: { backupEligible, backupState, backupSource, updatedAt } };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }

  private async handleDeletePasskey(payload: MessagePayload): Promise<unknown> {
    try {
      const credentialId = payload.credentialId as string;
      const passkeys = await this.loadPasskeys();
      const filtered = passkeys.filter(
        (p) => p.credentialId !== credentialId && p.id !== credentialId
      );

      if (filtered.length < passkeys.length) {
        await this.recordDeletions(
          passkeys
            .filter((entry) => !filtered.includes(entry))
            .map(({ id }) => ({ kind: 'passkey', id, deletedAt: Date.now() }))
        );
        await this.savePasskeys(filtered);
        await this.unfileRecords(
          'passkey',
          passkeys.filter((entry) => !filtered.includes(entry)).map(({ id }) => id)
        );
        this.logSync('PASSKEY_DELETED', { credentialId });
        await this.noteVaultChange();
        return { success: true, message: 'Passkey deleted' };
      }
      return { success: false, error: 'Passkey not found' };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }

  // ==================== TOTP OPERATIONS ====================

  private async handleListTotpEntries(): Promise<unknown> {
    try {
      const entries = await loadTotpEntries();
      return { success: true, entries, count: entries.length };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      logger.error('Error listing TOTP entries:', error);
      return { success: false, error: message };
    }
  }

  private async handleImportVault(payload: MessagePayload): Promise<unknown> {
    const rawPasskeys = Array.isArray(payload.passkeys)
      ? (payload.passkeys as StoredPasskey[])
      : [];
    const incomingTotp = Array.isArray(payload.totpEntries)
      ? (payload.totpEntries as StoredTotpEntry[])
      : [];
    if (rawPasskeys.some((entry) => !entry?.id || !entry.rpId || !entry.privateKey)) {
      return { success: false, error: 'Backup contains an invalid passkey' };
    }
    // A Fenko backup taken before issue #17 was fixed still holds Bitwarden IDs.
    const repair = repairCredentialIds(rawPasskeys);
    const incomingPasskeys = repair.passkeys;
    if (repair.deletions.length > 0) await this.recordDeletions(repair.deletions);
    const deletions = await this.loadDeletions();
    for (const item of incomingPasskeys) {
      Object.assign(item, restoreRecord(item, deletions, 'passkey'));
    }
    for (const item of incomingTotp) {
      if (item?.id) {
        Object.assign(item, restoreRecord(item, deletions, 'totp'));
      }
    }
    const backupRepairs = Array.isArray(payload.backupRepairs)
      ? (payload.backupRepairs as BackupRepair[])
      : [];
    const { records: passkeys, repaired } = applyBackupRepairs(
      await this.loadPasskeys(),
      backupRepairs
    );
    const knownPasskeys = new Set(passkeys.map((entry) => entry.id));
    const newPasskeys = incomingPasskeys.filter((entry) => !knownPasskeys.has(entry.id));
    if (newPasskeys.length > 0 || repaired > 0) {
      await this.savePasskeys([...passkeys, ...newPasskeys]);
    }

    const totpEntries = await loadTotpEntries();
    const knownTotp = new Set(totpEntries.map((entry) => entry.id));
    const newTotp = incomingTotp.filter((entry) => entry?.id && !knownTotp.has(entry.id));
    if (newTotp.length > 0) await saveTotpEntries([...totpEntries, ...newTotp]);

    // A v1 backup has no folders, so its records land at the root.
    const backupFolders = readFolderState(payload.folders);
    if (backupFolders.folders.length > 0 || backupFolders.memberships.length > 0) {
      const restored = new Set([
        ...newPasskeys.map(({ id }) => `passkey:${id}`),
        ...newTotp.map(({ id }) => `totp:${id}`),
      ]);
      await saveFolders(
        restoreFolders(await loadFolders(), backupFolders, (kind, id) =>
          restored.has(`${kind}:${id}`)
        )
      );
    }

    if (newPasskeys.length > 0 || newTotp.length > 0 || repaired > 0) {
      await this.noteVaultChange();
    }
    return {
      success: true,
      passkeys: newPasskeys.length,
      totpEntries: newTotp.length,
      backupRepaired: repaired,
    };
  }

  private async handleExportVault(): Promise<unknown> {
    return {
      success: true,
      exportedAt: new Date().toISOString(),
      deletions: await this.loadDeletions(),
      passkeys: await this.loadPasskeys(),
      totpEntries: await loadTotpEntries(),
      folders: await loadFolders(),
    };
  }

  private async handleClearVault(): Promise<unknown> {
    const deletedAt = Date.now();
    const passkeyIds = (await this.loadPasskeys()).map(({ id }) => id);
    const totpIds = (await loadTotpEntries()).map(({ id }) => id);
    await this.recordDeletions([
      ...passkeyIds.map((id) => ({ kind: 'passkey' as const, id, deletedAt })),
      ...totpIds.map((id) => ({ kind: 'totp' as const, id, deletedAt })),
    ]);
    await this.savePasskeys([]);
    await saveTotpEntries([]);
    await this.unfileRecords('passkey', passkeyIds);
    await this.unfileRecords('totp', totpIds);
    await clearSiteIcons();
    await this.noteVaultChange();
    return { success: true };
  }

  // ==================== FOLDERS ====================
  // Folders change no record, so they neither count as a sync change nor
  // travel in a v4 bundle.

  private async handleListFolders(): Promise<unknown> {
    try {
      return { success: true, ...(await loadFolders()) };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }

  private async handleEditFolders(payload: MessagePayload): Promise<unknown> {
    try {
      const next = await this.editFolders(await loadFolders(), payload);
      await saveFolders(next);
      return { success: true, ...next };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      const code = error instanceof FolderError ? error.code : undefined;
      return { success: false, error: message, ...(code && { code }) };
    }
  }

  private async editFolders(state: FolderState, payload: MessagePayload): Promise<FolderState> {
    const text = (value: unknown): string => (typeof value === 'string' ? value : '');
    const id = text(payload.id);
    const parentId = text(payload.parentId) || null;
    const folderId = text(payload.folderId) || null;

    switch (payload.action) {
      case 'create':
        return createFolder(state, text(payload.name), parentId);
      case 'rename':
        return renameFolder(state, id, text(payload.name));
      case 'move':
        return moveFolder(state, id, parentId);
      case 'delete':
        return deleteFolder(state, id);
      case 'file': {
        const recordId = text(payload.recordId);
        if (payload.recordKind === 'passkey') {
          if (!(await this.loadPasskeys()).some((entry) => entry.id === recordId)) {
            throw new Error('Passkey not found');
          }
          return fileRecord(state, 'passkey', recordId, folderId);
        }
        if (payload.recordKind === 'totp') {
          if (!(await loadTotpEntries()).some((entry) => entry.id === recordId)) {
            throw new Error('Entry not found');
          }
          return fileRecord(state, 'totp', recordId, folderId);
        }
        throw new Error('Unknown record kind');
      }
      default:
        throw new Error('Unknown folder action');
    }
  }

  /**
   * A deleted record leaves its folder. Bookkeeping: the record is already
   * gone, and a stale entry for a missing record is harmless, so a failure
   * here is logged instead of failing the delete.
   */
  private async unfileRecords(kind: 'passkey' | 'totp', ids: string[]): Promise<void> {
    try {
      const before = await loadFolders();
      const after = ids.reduce((state, id) => fileRecord(state, kind, id, null), before);
      if (after !== before) {
        await saveFolders(after);
      }
    } catch (error) {
      logger.error('Failed to unfile deleted records:', error);
    }
  }

  private async handleFactoryReset(): Promise<unknown> {
    await syncService.disconnect();
    await this.stopExtraSyncs();
    await secureStorage.lock();
    await clearWebAuthnLog();
    await chrome.storage.local.clear();
    return { success: true };
  }

  private async handleUpgradeBackupStatus(): Promise<unknown> {
    return { success: true, required: await this.isUpgradeBackupRequired() };
  }

  /**
   * The post-upgrade gate only protects entries that exist. Once the vault
   * holds nothing to back up (emptied by a sync merge, say) the gate is moot,
   * and keeping it would leave the vault read-only for good, because there is
   * no backup to export that would clear it. While the vault is locked its
   * contents are unknown, so the gate stays.
   */
  private async isUpgradeBackupRequired(): Promise<boolean> {
    const result = await chrome.storage.local.get(UPGRADE_BACKUP_REQUIRED_KEY);
    if (result[UPGRADE_BACKUP_REQUIRED_KEY] !== true) return false;
    try {
      const [passkeys, totpEntries] = await Promise.all([this.loadPasskeys(), loadTotpEntries()]);
      if (passkeys.length > 0 || totpEntries.length > 0) return true;
    } catch {
      return true;
    }
    await chrome.storage.local.remove(UPGRADE_BACKUP_REQUIRED_KEY);
    return false;
  }

  private async handleCompleteUpgradeBackup(): Promise<unknown> {
    await chrome.storage.local.remove(UPGRADE_BACKUP_REQUIRED_KEY);
    return { success: true };
  }

  private async handleAddTotpEntry(payload: MessagePayload): Promise<unknown> {
    try {
      const otpauthUri = payload.otpauthUri as string | undefined;
      const entryInput = payload.entry as Partial<StoredTotpEntry> | undefined;

      let entry: StoredTotpEntry;

      if (otpauthUri) {
        const parsed = parseOtpauth(otpauthUri);
        const secretB64 = arrayBufferToBase64(parsed.secret.buffer as ArrayBuffer);
        entry = {
          id: generateTotpId(),
          type: parsed.type,
          issuer: parsed.issuer,
          account: parsed.account,
          secretB64,
          algorithm: parsed.algorithm,
          digits: parsed.digits,
          period: parsed.period,
          counter: parsed.counter,
          createdAt: Date.now(),
        };
      } else if (entryInput && entryInput.issuer && entryInput.secretB64) {
        entry = {
          id: entryInput.id || generateTotpId(),
          type: entryInput.type || 'totp',
          issuer: entryInput.issuer,
          account: entryInput.account || '',
          secretB64: entryInput.secretB64,
          algorithm: entryInput.algorithm || 'SHA1',
          digits: entryInput.digits || 6,
          period: entryInput.period || 30,
          counter: entryInput.counter || 0,
          createdAt: entryInput.createdAt || Date.now(),
        };
      } else {
        return { success: false, error: 'Provide otpauthUri or a complete entry' };
      }

      await addTotpEntryStore(entry);
      this.logSync('TOTP_CREATED', { id: entry.id, issuer: entry.issuer });
      await this.noteVaultChange();
      return { success: true, entry };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      logger.error('Error adding TOTP entry:', error);
      return { success: false, error: message };
    }
  }

  private async handleDeleteTotpEntry(payload: MessagePayload): Promise<unknown> {
    try {
      const id = payload.id as string;
      if (!id) return { success: false, error: 'Missing id' };
      if (!(await loadTotpEntries()).some((entry) => entry.id === id)) {
        return { success: false, error: 'Entry not found' };
      }
      await this.recordDeletions([{ kind: 'totp', id, deletedAt: Date.now() }]);
      const deleted = await deleteTotpEntryStore(id);
      if (!deleted) return { success: false, error: 'Entry not found' };
      await this.unfileRecords('totp', [id]);
      this.logSync('TOTP_DELETED', { id });
      await this.noteVaultChange();
      return { success: true };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      logger.error('Error deleting TOTP entry:', error);
      return { success: false, error: message };
    }
  }

  private async handleGenerateTotpCode(payload: MessagePayload): Promise<unknown> {
    try {
      const id = payload.id as string;
      const counter = payload.counter as number | undefined;
      const timestamp = (payload.timestamp as number | undefined) ?? Date.now();
      if (!id) return { success: false, error: 'Missing id' };

      const entries = await loadTotpEntries();
      const entry = entries.find((e) => e.id === id);
      if (!entry) return { success: false, error: 'Entry not found' };

      const secret = entryToSecretBytes(entry);
      const code =
        entry.type === 'hotp'
          ? generateHotpCode({
              secret,
              algorithm: entry.algorithm,
              digits: entry.digits,
              counter: counter ?? entry.counter,
            })
          : generateTotpCode({
              secret,
              algorithm: entry.algorithm,
              digits: entry.digits,
              period: entry.period,
              timestamp,
            });

      return {
        success: true,
        code,
        algorithm: entry.algorithm,
        digits: entry.digits,
        type: entry.type,
        timestamp,
      };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      logger.error('Error generating TOTP code:', error);
      return { success: false, error: message };
    }
  }

  // An HOTP code is single-use, so issuing one advances the stored counter.
  // GENERATE_TOTP_CODE stays a pure read and never consumes a counter value.
  private async handleNextHotpCode(payload: MessagePayload): Promise<unknown> {
    try {
      const id = payload.id as string;
      if (!id) return { success: false, error: 'Missing id' };
      const issued = await issueHotpCode(id);
      if (!issued) return { success: false, error: 'Entry not found' };
      this.logSync('HOTP_COUNTER_ADVANCED', { id, counter: issued.entry.counter });
      await this.noteVaultChange();
      return {
        success: true,
        code: issued.code,
        counter: issued.counter,
        entry: issued.entry,
      };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      logger.error('Error issuing HOTP code:', error);
      return { success: false, error: message };
    }
  }

  // ==================== SYNC OPERATIONS ====================

  private async createSyncChain(deviceName: string, wordCount: number): Promise<unknown> {
    try {
      const mnemonic = await generateMnemonic(wordCount);
      const seedBytes = mnemonicToBytes(mnemonic);
      const keypair = await deriveEd25519Keypair(seedBytes);
      const deviceId = crypto.randomUUID();

      const seedHashBuffer = await crypto.subtle.digest('SHA-256', new Uint8Array(seedBytes));
      const seedHashHex = Array.from(new Uint8Array(seedHashBuffer))
        .map((b: number) => b.toString(16).padStart(2, '0'))
        .join('');
      const chainId = seedHashHex.substring(0, 32);

      const newDevice: SyncDevice = {
        id: deviceId,
        name: deviceName,
        deviceType: this.getDeviceType(),
        publicKey: Array.from(keypair.publicKey)
          .map((b: number) => b.toString(16).padStart(2, '0'))
          .join(''),
        createdAt: Date.now(),
        lastSeen: Date.now(),
        isThisDevice: true,
      };

      const chain: SyncChain = {
        id: chainId,
        createdAt: Date.now(),
        devices: [newDevice],
      };

      // A chain made by this build speaks v5 only: no older device can be on it.
      const syncState = await createSyncState(seedHashHex, chainId, ChainOrigin.Created);
      await this.saveSyncChain(
        { enabled: true, chainId, deviceId, deviceName, seedHash: seedHashHex },
        chain,
        syncState
      );

      await syncService.initialize(
        chainId,
        deviceId,
        seedHashHex,
        deviceName,
        this.syncVaultAdapter()
      );
      this.logSync('SYNC_CHAIN_CREATED', { chainId, deviceId });

      return { success: true, mnemonic, deviceId, chainId };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      console.error('Failed to create sync chain:', error);
      return { success: false, error: message };
    }
  }

  private async joinSyncChain(deviceName: string, mnemonic: string): Promise<unknown> {
    try {
      if (!validateMnemonic(mnemonic)) {
        return { success: false, error: 'Invalid recovery phrase' };
      }

      const seedBytes = mnemonicToBytes(mnemonic);
      const keypair = await deriveEd25519Keypair(seedBytes);
      const deviceId = crypto.randomUUID();
      const seedHashBuffer = await crypto.subtle.digest('SHA-256', new Uint8Array(seedBytes));
      const seedHashHex = Array.from(new Uint8Array(seedHashBuffer))
        .map((b: number) => b.toString(16).padStart(2, '0'))
        .join('');

      const newDevice: SyncDevice = {
        id: deviceId,
        name: deviceName,
        deviceType: this.getDeviceType(),
        publicKey: Array.from(keypair.publicKey)
          .map((b: number) => b.toString(16).padStart(2, '0'))
          .join(''),
        createdAt: Date.now(),
        lastSeen: Date.now(),
        isThisDevice: true,
      };

      const chainId = seedHashHex.substring(0, 32);

      const chain: SyncChain = {
        id: chainId,
        createdAt: Date.now(),
        devices: [newDevice],
      };

      const config: SyncConfig = {
        enabled: true,
        chainId,
        deviceId,
        deviceName,
        seedHash: seedHashHex,
      };

      // The chain may predate v5: the bridge stays pending until v5 settles
      // and shows whether a peer still needs it.
      const syncState = await createSyncState(seedHashHex, chainId, ChainOrigin.Joined);
      await this.saveSyncChain(config, chain, syncState);

      await syncService.initialize(
        chainId,
        deviceId,
        seedHashHex,
        deviceName,
        this.syncVaultAdapter()
      );
      await syncService.requestSync();
      this.logSync('SYNC_CHAIN_JOINED', { chainId, deviceId });

      return { success: true, deviceId };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      console.error('Failed to join sync chain:', error);
      return { success: false, error: message };
    }
  }

  /**
   * Save a chain this device just created or joined. With a PIN set, the seed
   * goes only into the encrypted store, which needs the vault unlocked, in the
   * same storage write as the cleartext config that keeps every other field.
   * Serialized with PIN setup and removal, which read both sync configs.
   */
  private saveSyncChain(
    config: SyncConfig,
    chain: SyncChain,
    syncState: SyncStateV5 | null
  ): Promise<void> {
    return this.withVault(async () => {
      if (!(await secureStorage.isSetup())) {
        await chrome.storage.local.set({
          [SYNC_CONFIG_KEY]: config,
          [SYNC_DEVICES_KEY]: chain,
          [SYNC_STATE_KEY]: syncState,
        });
        return;
      }
      const publicConfig = { ...config };
      delete publicConfig.seedHash;
      await secureStorage.storeSyncConfig(
        {
          chainId: config.chainId,
          deviceId: config.deviceId,
          deviceName: config.deviceName,
          seedHash: config.seedHash,
          enabled: config.enabled,
        },
        { [SYNC_CONFIG_KEY]: publicConfig, [SYNC_DEVICES_KEY]: chain, [SYNC_STATE_KEY]: syncState }
      );
    });
  }

  private async leaveSyncChain(): Promise<unknown> {
    try {
      // The default chain carries the root; leave the extra chains first.
      if ((await this.loadExtraChains()).length > 0) {
        return { success: false, error: 'Leave the other sync chains first.' };
      }
      await syncService.disconnect();

      // Serialized with PIN setup and removal, which read both sync configs.
      await this.withVault(async () => {
        await chrome.storage.local.set({
          [SYNC_CONFIG_KEY]: {
            enabled: false,
            chainId: null,
            deviceId: null,
            deviceName: null,
            seedHash: null,
          },
          [SYNC_DEVICES_KEY]: null,
          [SYNC_STATE_KEY]: null,
        });
        // On no chain now: bindings name chains this device left.
        await chrome.storage.local.remove(SHARES_STORAGE_KEY);
        // Removing the PIN would otherwise bring the left chain back from the
        // encrypted copy.
        await secureStorage.deleteSyncConfig();
        // The journal belongs to the chain left.
        await deleteSyncJournal();
      });

      this.logSync('SYNC_CHAIN_LEFT', {});
      return { success: true };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      console.error('Failed to leave sync chain:', error);
      return { success: false, error: message };
    }
  }

  private async getSyncChainInfo(): Promise<unknown> {
    try {
      const chainResult = await chrome.storage.local.get(SYNC_DEVICES_KEY);
      const chain: SyncChain = chainResult[SYNC_DEVICES_KEY];
      const configResult = await chrome.storage.local.get(SYNC_CONFIG_KEY);
      const config: SyncConfig = configResult[SYNC_CONFIG_KEY];

      if (!chain || !config || !config.enabled) {
        return { success: true, chainInfo: null };
      }

      const thisDeviceId = config.deviceId;
      const chainInfo: SyncChain = {
        ...chain,
        devices: chain.devices.map((d) => ({
          ...d,
          isThisDevice: d.id === thisDeviceId,
        })),
      };

      return { success: true, chainInfo };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      console.error('Failed to get sync chain info:', error);
      return { success: false, error: message };
    }
  }

  /** Seeds of extra chains; null while a PIN'd vault is locked. */
  private async readChainSeeds(): Promise<Record<string, string> | null> {
    try {
      return await loadChainSeeds();
    } catch {
      return null;
    }
  }

  /** Start every extra chain not running yet. A locked vault starts none. */
  private async startExtraSyncs(): Promise<void> {
    const extras = await this.loadExtraChains();
    if (extras.length === 0) {
      return;
    }
    const seeds = await this.readChainSeeds();
    if (!seeds) {
      return;
    }
    await Promise.all(
      extras.map(async (extra) => {
        const seedHash = seeds[extra.chainId];
        if (!seedHash) {
          return;
        }
        let service = this.extraSyncs.get(extra.chainId);
        if (!service) {
          service = new SyncService(ChainRole.Extra);
          this.extraSyncs.set(extra.chainId, service);
        }
        try {
          await service.initialize(
            extra.chainId,
            extra.deviceId,
            seedHash,
            extra.deviceName || undefined,
            this.syncVaultAdapter(extra.chainId)
          );
        } catch (error) {
          logger.error('Failed to start an extra sync chain:', error);
        }
      })
    );
  }

  private async stopExtraSyncs(): Promise<void> {
    const services = [...this.extraSyncs.values()];
    this.extraSyncs.clear();
    await Promise.all(services.map((service) => service.disconnect()));
  }

  /** Chains, their status, and the collections each carries, for the sync settings. */
  private async getSyncChains(): Promise<unknown> {
    try {
      const chains = await this.currentChains();
      const config = (await chrome.storage.local.get(SYNC_CONFIG_KEY))[SYNC_CONFIG_KEY] as
        | SyncConfig
        | undefined;
      const extras = await this.loadExtraChains();
      const describe = (
        chainId: string,
        service: SyncService | undefined,
        entry: { label: string; deviceName: string; isDefault: boolean },
        lastSync: number | null
      ) => {
        const status = service?.getStatus();
        const running = status?.chainId === chainId;
        return {
          chainId,
          ...entry,
          running,
          connected: running && status!.connected,
          lastError: status?.lastError || '',
          devices: (running && service!.syncOverview([], null)?.devices.length) || 0,
          lastSync,
        };
      };
      const list = [];
      if (chains.defaultId) {
        list.push(
          describe(
            chains.defaultId,
            syncService,
            { label: '', deviceName: config?.deviceName || '', isDefault: true },
            this.syncStatus.lastSyncSuccess
          )
        );
      }
      for (const extra of extras) {
        list.push(
          describe(
            extra.chainId,
            this.extraSyncs.get(extra.chainId),
            { label: extra.label, deviceName: extra.deviceName, isDefault: false },
            this.extraPublished.get(extra.chainId) ?? null
          )
        );
      }

      if ((await secureStorage.isSetup()) && !secureStorage.isStorageUnlocked()) {
        return { success: true, chains: list, collections: [], locked: true };
      }
      const folders = await this.withVault(() => loadFolders(StorageActivity.Maintenance));
      const bound = collectionChains(folders, await this.loadShares(), chains);
      const names = new Map(folders.folders.map((folder) => [folder.id, folder.name]));
      const collections = Object.entries(bound).map(([id, ids]) => ({
        id,
        name: names.get(id) || '',
        chains: ids,
      }));
      return { success: true, chains: list, collections, locked: false };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }

  private async seedHashOf(mnemonic: string): Promise<string> {
    const digest = await crypto.subtle.digest('SHA-256', new Uint8Array(mnemonicToBytes(mnemonic)));
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
  }

  /**
   * Create or join a chain beside the default one. It carries nothing until a
   * collection is bound to it, and never runs the v4 bridge.
   */
  private async addExtraChain(payload: MessagePayload, origin: ChainOrigin): Promise<unknown> {
    try {
      const chains = await this.currentChains();
      if (!chains.defaultId) {
        return { success: false, error: 'Set up sync first.' };
      }
      const label = String(payload.label || '')
        .trim()
        .slice(0, 64);
      // Same device name as on the default chain, unless one is given.
      const config = (await chrome.storage.local.get(SYNC_CONFIG_KEY))[SYNC_CONFIG_KEY] as
        | SyncConfig
        | undefined;
      const deviceName =
        String(payload.deviceName || '').trim() || config?.deviceName || this.getDeviceType();
      let mnemonic = String(payload.mnemonic || '')
        .trim()
        .toLowerCase();
      if (origin === ChainOrigin.Created) {
        mnemonic = await generateMnemonic(Number(payload.wordCount) === 12 ? 12 : 24);
      } else if (!validateMnemonic(mnemonic)) {
        return { success: false, error: 'Invalid recovery phrase' };
      }

      const seedHash = await this.seedHashOf(mnemonic);
      const chainId = seedHash.substring(0, 32);
      if (chains.ids.includes(chainId)) {
        return { success: false, error: 'This device is already on that chain.' };
      }
      const extra: ExtraChain = {
        chainId,
        deviceId: crypto.randomUUID(),
        deviceName,
        label,
        createdAt: Date.now(),
      };
      // No v4 bridge on an extra chain, whether created or joined.
      const syncState = await createSyncState(seedHash, chainId, ChainOrigin.Created);
      await this.withVault(async () => {
        await saveChainSeeds({ ...(await loadChainSeeds()), [chainId]: seedHash });
        await chrome.storage.local.set({
          [SYNC_CHAINS_KEY]: [...(await this.loadExtraChains()), extra],
          [syncStateKey(chainId)]: syncState,
        });
      });
      await this.startExtraSyncs();
      this.logSync('EXTRA_CHAIN_ADDED', { chainId, origin });
      return {
        success: true,
        chainId,
        ...(origin === ChainOrigin.Created ? { mnemonic } : {}),
      };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }

  /**
   * Leave an extra chain. Records it brought stay here; its collections stay
   * off every chain until bound again.
   */
  private async leaveExtraChain(payload: MessagePayload): Promise<unknown> {
    try {
      const chainId = String(payload.chainId || '');
      const service = this.extraSyncs.get(chainId);
      this.extraSyncs.delete(chainId);
      this.extraPublished.delete(chainId);
      await service?.disconnect();
      await this.withVault(async () => {
        const seeds = await loadChainSeeds();
        delete seeds[chainId];
        await saveChainSeeds(seeds);
        const shares = await this.loadShares();
        await this.saveShares(forgetChain(shares, chainId), shares);
        const extras = (await this.loadExtraChains()).filter((extra) => extra.chainId !== chainId);
        await chrome.storage.local.set({ [SYNC_CHAINS_KEY]: extras });
        await chrome.storage.local.remove(syncStateKey(chainId));
      });
      this.logSync('EXTRA_CHAIN_LEFT', { chainId });
      return { success: true };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }

  /** Bind a collection (top-level folder) to a chain, or unbind it. */
  private async bindCollectionTo(payload: MessagePayload): Promise<unknown> {
    try {
      const folderId = String(payload.folderId || '');
      const chainId = String(payload.chainId || '');
      const bound = payload.bound === true;
      const chains = await this.currentChains();
      if (!chains.ids.includes(chainId)) {
        return { success: false, error: 'Unknown sync chain' };
      }
      await this.withVault(async () => {
        const folders = await loadFolders(StorageActivity.Maintenance);
        if (!(folderId in collectionChains(folders, {}, chains))) {
          throw new FolderError(FolderErrorCode.Missing);
        }
        const shares = await this.loadShares();
        await this.saveShares(bindCollection(shares, folderId, chainId, bound, chains), shares);
      });
      this.nudgeChains();
      return { success: true };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }

  /**
   * Take another device off this device's list, for good. This is not
   * revocation: the device keeps the recovery phrase and the keys derived
   * from it. The settings page says so, and offers a new chain instead.
   */
  private async removeSyncDevice(deviceId: string): Promise<unknown> {
    try {
      if (!deviceId) return { success: false, error: 'No device given' };
      const config = (await chrome.storage.local.get(SYNC_CONFIG_KEY))[SYNC_CONFIG_KEY] as
        | SyncConfig
        | undefined;
      const result = await removeDevice(deviceId, config?.deviceId ?? null);
      if (result === 'no-chain') return { success: false, error: 'Sync chain not found' };
      if (result === 'this-device') {
        return { success: false, error: 'This device leaves the chain instead' };
      }
      this.logSync('SYNC_DEVICE_REMOVED', { deviceId: deviceId.substring(0, 8) });
      return { success: true };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      console.error('Failed to remove sync device:', error);
      return { success: false, error: message };
    }
  }

  private getDeviceType(): string {
    const platform = navigator.platform?.toLowerCase() || '';
    const isMobile = /android|iphone|ipad|ipod/.test(platform);

    if (isMobile) return 'Mobile';
    if (platform.includes('mac')) return 'Desktop (macOS)';
    if (platform.includes('win')) return 'Desktop (Windows)';
    if (platform.includes('linux')) return 'Desktop (Linux)';
    return 'Desktop';
  }

  private async getSyncStatus(): Promise<unknown> {
    try {
      const configResult = await chrome.storage.local.get(SYNC_CONFIG_KEY);
      const config: SyncConfig = configResult[SYNC_CONFIG_KEY];
      const passkeys = await this.loadPasskeys();

      // The in-memory status is loaded from storage at startup and is the only
      // writer since; re-reading storage here could undo a concurrent update.
      await this.syncStatusLoaded;
      this.syncStatus = { ...this.syncStatus, localPasskeyCount: passkeys.length };

      const isEnabled = config?.enabled || false;

      this.logSync('GET_SYNC_STATUS', {
        enabled: isEnabled,
        localCount: passkeys.length,
        pendingChanges: this.syncStatus.pendingChanges,
      });

      return {
        success: true,
        status: {
          enabled: isEnabled,
          chainId: config?.chainId || null,
          deviceId: config?.deviceId || null,
          ...this.syncStatus,
          lastError: syncService.getStatus().lastError || this.syncStatus.lastError,
        },
      };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      logger.error('Error getting sync status:', error);
      return { success: false, error: message };
    }
  }

  /**
   * Sync v5 settings for the sync settings page. Read from the stored state
   * when v5 is not running here (locked vault, offline), so they show then too.
   */
  private async getSyncV5Info(): Promise<unknown> {
    try {
      const stored = await chrome.storage.local.get([
        SYNC_CONFIG_KEY,
        SYNC_DEVICES_KEY,
        SYNC_STATE_KEY,
      ]);
      const config = stored[SYNC_CONFIG_KEY] as SyncConfig | undefined;
      if (!config?.enabled || !config.chainId) {
        return { success: true, info: null };
      }

      const chain = stored[SYNC_DEVICES_KEY] as SyncChain | null;
      const known = (chain?.devices || [])
        .filter((device) => device.id !== config.deviceId && !device.isThisDevice)
        .map((device) => device.id)
        .concat(removedDeviceIds(chain));
      const digest = await this.localVaultDigest();
      const live = syncService.syncOverview(known, digest);
      if (live) {
        return { success: true, info: { ...live, running: true } };
      }

      const state = readSyncState(stored[SYNC_STATE_KEY], config.chainId);
      if (state.kind === 'newer') {
        return { success: true, info: { newer: true } };
      }
      if (state.kind === 'missing') {
        return { success: true, info: null };
      }
      const overview = describeSync(state.state, known, digest);
      return { success: true, info: { ...overview, v4RelayKey: null, running: false } };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }

  // The digest peers compare against; null while a PIN'd vault is locked.
  private async localVaultDigest(): Promise<string | null> {
    if ((await secureStorage.isSetup()) && !secureStorage.isStorageUnlocked()) {
      return null;
    }
    // Peers on the default chain report the digest of what it carries.
    const chainId = (await this.currentChains()).defaultId;
    return this.withVault(async () => {
      if (chainId) {
        return vaultDigest(await this.chainContents(chainId));
      }
      const snapshot = await this.readVaultSnapshot();
      const folders = await loadFolders(StorageActivity.Maintenance);
      return vaultDigest({ ...snapshot, folders } as Parameters<typeof vaultDigest>[0]);
    });
  }

  /**
   * Relay health, peers, alerts and journal for sync settings. While sync is
   * not running here the stored journal still shows, unless the vault is locked.
   */
  private async getSyncMonitor(): Promise<unknown> {
    try {
      const stored = await chrome.storage.local.get([
        SYNC_CONFIG_KEY,
        SYNC_DEVICES_KEY,
        SYNC_STATE_KEY,
      ]);
      const config = stored[SYNC_CONFIG_KEY] as SyncConfig | undefined;
      if (!config?.enabled || !config.chainId) {
        return { success: true, monitor: null };
      }
      const legacy = this.legacyDevices(config, stored);
      const live = syncService.syncMonitor();
      if (live) {
        return { success: true, monitor: live, running: true, legacy };
      }
      if ((await secureStorage.isSetup()) && !secureStorage.isStorageUnlocked()) {
        return { success: true, monitor: null, locked: true };
      }
      const monitor = SyncMonitor.load(await loadSyncJournal(), config.chainId, { save() {} });
      return { success: true, monitor: monitor.report(), running: false, legacy };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }

  // Devices only heard on v4 that have not announced v5, while the bridge runs.
  private legacyDevices(
    config: SyncConfig,
    stored: Record<string, unknown>
  ): Array<{ name: string; lastSeen: number }> {
    const state = readSyncState(stored[SYNC_STATE_KEY], config.chainId || '');
    if (state.kind !== 'ready' || !state.state.bridge.on) {
      return [];
    }
    const chain = stored[SYNC_DEVICES_KEY] as SyncChain | null;
    return (chain?.devices || [])
      .filter((device) => device.id !== config.deviceId && !device.isThisDevice)
      .filter((device) => !state.state.upgraded.includes(device.id))
      .map((device) => ({ name: device.name, lastSeen: device.lastSeen }));
  }

  private async dismissSyncAlerts(): Promise<unknown> {
    try {
      if (syncService.dismissSyncAlerts()) {
        return { success: true };
      }
      const config = (await chrome.storage.local.get(SYNC_CONFIG_KEY))[SYNC_CONFIG_KEY] as
        | SyncConfig
        | undefined;
      if (!config?.chainId) {
        return { success: true };
      }
      const monitor = SyncMonitor.load(await loadSyncJournal(), config.chainId, {
        save: (record) => this.withVault(() => saveSyncJournal(record)),
      });
      monitor.dismiss();
      await monitor.flush();
      return { success: true };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }

  private async syncV5Action(payload: MessagePayload): Promise<unknown> {
    try {
      const action = payload.action as SyncAction;
      if (!Object.values(SyncAction).includes(action)) {
        throw new Error('Unknown sync action');
      }
      const deviceId = typeof payload.deviceId === 'string' ? payload.deviceId : '';
      await syncService.applySyncAction(action, deviceId);
      return { success: true };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }

  private async loadSyncStatus(): Promise<void> {
    try {
      const persisted = (await chrome.storage.local.get(SYNC_STATUS_KEY))[SYNC_STATUS_KEY];
      if (persisted && typeof persisted === 'object') {
        this.syncStatus = { ...this.syncStatus, ...persisted };
      }
    } catch (error) {
      logger.error('Failed to load sync status:', error);
    }
  }

  /**
   * Every write goes through here once the persisted status is loaded. Pass a
   * function to derive the update from the current status, so concurrent
   * read-modify-write updates (pending change counts) are not lost.
   */
  private async updateSyncStatus(
    updates: Partial<SyncStatus> | ((current: SyncStatus) => Partial<SyncStatus>)
  ): Promise<void> {
    await this.syncStatusLoaded;
    const changes = typeof updates === 'function' ? updates(this.syncStatus) : updates;
    this.syncStatus = { ...this.syncStatus, ...changes };
    await chrome.storage.local.set({ [SYNC_STATUS_KEY]: this.syncStatus });
    this.logSync('SYNC_STATUS_UPDATE', changes);
  }

  /**
   * Count a saved vault change for sync and push it out. This is
   * bookkeeping: the change is already stored, so a failure here (a full
   * storage quota, an unreachable relay) is logged instead of turning the
   * caller's success into an error. A registration reported as failed after
   * its passkey was saved leaves a passkey the site never received.
   */
  private async noteVaultChange(): Promise<void> {
    try {
      await this.incrementPendingChanges();
    } catch (error) {
      logger.error('Failed to count a pending sync change:', error);
    }
    void Promise.resolve(this.triggerSync()).catch((error) =>
      logger.error('Failed to start a sync:', error)
    );
  }

  private async incrementPendingChanges(): Promise<void> {
    await this.updateSyncStatus((current) => ({
      pendingChanges: current.pendingChanges + 1,
    }));
  }

  private logSync(action: string, details?: Record<string, unknown>): void {
    // Gate behind the debug toggle so sync activity (chainId, credential IDs,
    // device names) is not streamed to the console when debug logging is off.
    logger.debug(`[SYNC] ${action}`, details || '');
  }

  /** Only with debug logging on, and only in memory: see webauthn-log.ts. */
  private logWebAuthn(
    action: string,
    level: 'info' | 'warn' | 'error',
    message: string,
    data?: { rpId?: string; credentialId?: string; [key: string]: unknown }
  ): Promise<void> {
    return appendWebAuthnLog({ level, category: action, message, data });
  }

  private async handleTriggerSync(): Promise<unknown> {
    syncService.retryPending();
    await this.triggerSync();
    return { success: true };
  }

  private async getSyncDebugInfo(): Promise<unknown> {
    try {
      const debugInfo = syncService.getDebugInfo();
      return { success: true, debugInfo };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }

  private async getSyncDebugLogs(): Promise<unknown> {
    try {
      const logs = syncService.getDebugLogs();
      return { success: true, logs };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }

  private async clearSyncDebugLogs(): Promise<unknown> {
    try {
      syncService.clearDebugLogs();
      return { success: true };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }

  private async triggerSync(): Promise<void> {
    const configResult = await chrome.storage.local.get(SYNC_CONFIG_KEY);
    const config: SyncConfig = configResult[SYNC_CONFIG_KEY];

    if (!config?.enabled) {
      this.logSync('TRIGGER_SYNC_SKIPPED', { reason: 'sync not enabled' });
      return;
    }

    this.logSync('TRIGGER_SYNC', {
      chainId: config.chainId,
      pendingChanges: this.syncStatus.pendingChanges,
    });

    await this.updateSyncStatus((current) => ({
      lastSyncAttempt: Date.now(),
      connectionStatus: 'connecting',
      pendingChanges: Math.max(1, current.pendingChanges),
    }));

    try {
      const passkeys = await this.loadPasskeys();

      const syncStatus = syncService.getStatus();
      if (!syncStatus.connected) {
        // A PIN-protected vault keeps the seed only in the encrypted store.
        const seedHash = await this.resolveSyncSeedHash(config);
        if (config.chainId && config.deviceId && seedHash) {
          await syncService.initialize(
            config.chainId,
            config.deviceId,
            seedHash,
            config.deviceName || undefined,
            this.syncVaultAdapter()
          );
        }
      }

      await syncService.broadcastPasskeyUpdate(
        passkeys as SyncPasskey[],
        (await loadTotpEntries()) as SyncTotpEntry[]
      );
      await syncService.requestSync();
      // Extra chains: start any not running, republish the rest.
      await this.startExtraSyncs();
      this.nudgeChains(config.chainId || undefined);

      // Both calls return quietly when no relay is open, and initialize()
      // gives up waiting after a grace period. Report what actually happened.
      if (!syncService.getStatus().connected) {
        await this.updateSyncStatus({
          connectionStatus: 'disconnected',
          localPasskeyCount: passkeys.length,
        });
        this.logSync('SYNC_NOT_CONNECTED', { passkeyCount: passkeys.length });
        return;
      }

      await this.updateSyncStatus({
        connectionStatus: 'connected',
        lastError: null,
        localPasskeyCount: passkeys.length,
      });

      this.logSync('SYNC_QUEUED', { passkeyCount: passkeys.length });
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      await this.updateSyncStatus({
        connectionStatus: 'error',
        lastError: message,
      });
      this.logSync('SYNC_ERROR', { error: message });
    }
  }

  // ==================== SECURE STORAGE HANDLERS ====================

  private async handleSetupMasterPassword(payload: { password: string }): Promise<unknown> {
    try {
      const { password } = payload;
      const problem = vaultSecretProblem(password);
      if (problem) return { success: false, error: problem };

      // Runs serialized with the other vault jobs, so this cannot race a
      // concurrent setup. On a configured vault initialize() would just unlock
      // it, and the reconcile below would then overwrite the encrypted store
      // with raw storage that the first setup already emptied.
      if (await secureStorage.isSetup()) {
        return { success: false, error: 'A PIN is already set' };
      }

      const unlocked = await secureStorage.initialize(password);
      if (!unlocked) {
        return { success: false, error: 'Failed to initialize secure storage' };
      }

      const configResult = await chrome.storage.local.get(SYNC_CONFIG_KEY);
      const config: SyncConfig = configResult[SYNC_CONFIG_KEY];
      if (config?.seedHash) {
        await secureStorage.storeSyncConfig({
          chainId: config.chainId || '',
          deviceId: config.deviceId || '',
          deviceName: config.deviceName || '',
          seedHash: config.seedHash,
          enabled: config.enabled || false,
        });
        logger.info('Migrated sync config to secure storage');
      }

      await this.reconcileSecureStorageFromRaw();
      const rawSeeds = (await chrome.storage.local.get(CHAIN_SEEDS_KEY))[CHAIN_SEEDS_KEY];
      if (rawSeeds) {
        await secureStorage.storeChainSeeds(rawSeeds);
      }
      await chrome.storage.local.remove([
        PASSKEY_STORAGE_KEY,
        'totp_entries',
        FOLDERS_STORAGE_KEY,
        SYNC_JOURNAL_KEY,
        CHAIN_SEEDS_KEY,
      ]);
      if (config?.seedHash) {
        const publicConfig = { ...config };
        delete publicConfig.seedHash;
        await chrome.storage.local.set({ [SYNC_CONFIG_KEY]: publicConfig });
      }
      await this.stripCleartextChainSeed();

      return { success: true, message: 'Master password setup complete' };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      console.error('Failed to setup master password:', error);
      return { success: false, error: message };
    }
  }

  private async handleUnlockSecureStorage(payload: { password: string }): Promise<unknown> {
    try {
      const { password } = payload;
      if (!password) {
        return { success: false, error: 'Password is required' };
      }

      const unlocked = await this.withVault(async () => {
        const ready = await secureStorage.initialize(password);
        if (ready) {
          await this.migrateLegacyRawStorage();
          await this.stripCleartextChainSeed();
          await this.repairStoredCredentialIds();
        }
        return ready;
      });
      if (!unlocked) {
        return { success: false, error: 'Invalid password or storage not initialized' };
      }
      await this.stampLegacyBackupFlags();
      // The seed lives in the encrypted store, so sync could not have started
      // while locked. Now that the key is in memory, bring it up.
      await this.initializeSyncService();

      return { success: true, message: 'Secure storage unlocked' };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      console.error('Failed to unlock secure storage:', error);
      // A vault set up by a newer build: say so rather than "wrong PIN".
      const code = error instanceof UnsupportedKdfError ? error.code : undefined;
      return { success: false, error: message, ...(code ? { code } : {}) };
    }
  }

  /**
   * Push the freshest raw storage into the encrypted store. UI pages (popup
   * delete, import) run in a separate context without the in-memory key, so
   * they write only raw; they call this afterwards so the encrypted copy does
   * not go stale and clobber their change on the next background save. No-op
   * when locked or when no master password is configured.
   */
  private async handleReconcileStorage(): Promise<unknown> {
    try {
      await this.reconcileSecureStorageFromRaw();
      return { success: true };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      logger.error('Failed to reconcile storage:', error);
      return { success: false, error: message };
    }
  }

  private async handleLockSecureStorage(): Promise<unknown> {
    try {
      await syncService.disconnect();
      await this.stopExtraSyncs();
      await secureStorage.lock();
      await clearWebAuthnLog();
      return { success: true, message: 'Secure storage locked' };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      console.error('Failed to lock secure storage:', error);
      return { success: false, error: message };
    }
  }

  private async handleRemoveMasterPassword(payload: { currentPassword: string }): Promise<unknown> {
    try {
      const { currentPassword } = payload;
      if (!currentPassword) {
        return { success: false, error: 'Current PIN or passphrase is required' };
      }
      // The cleartext copy is written before the encrypted vault is removed,
      // so an interrupted removal always leaves at least one of them.
      const removed = await secureStorage.removeMasterPassword(currentPassword, async (vault) => {
        // Raw sync_config holds the live chain membership. The encrypted copy
        // only gives back the seed it kept out of cleartext, and only for
        // that same chain: it can be older than a leave or a join.
        const live = (await chrome.storage.local.get(SYNC_CONFIG_KEY))[SYNC_CONFIG_KEY] as
          | SyncConfig
          | undefined;
        const seedHash = vault.syncConfig?.seedHash;
        const restoreSeed =
          !live?.seedHash &&
          !!live?.chainId &&
          !!seedHash &&
          vault.syncConfig.chainId === live.chainId;
        await chrome.storage.local.set({
          [PASSKEY_STORAGE_KEY]: vault.passkeys,
          totp_entries: vault.totpEntries,
          ...(vault.folders ? { [FOLDERS_STORAGE_KEY]: vault.folders } : {}),
          ...(vault.syncJournal ? { [SYNC_JOURNAL_KEY]: vault.syncJournal } : {}),
          ...(vault.chainSeeds ? { [CHAIN_SEEDS_KEY]: vault.chainSeeds } : {}),
          ...(restoreSeed ? { [SYNC_CONFIG_KEY]: { ...live, seedHash } } : {}),
        });
      });
      if (!removed) {
        return {
          success: false,
          error: 'Failed to remove the lock — check your current PIN or passphrase',
        };
      }
      return { success: true, message: 'Master PIN removed' };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      console.error('Failed to remove master password:', error);
      return { success: false, error: message };
    }
  }

  private async handleIsSecureStorageUnlocked(): Promise<unknown> {
    try {
      const isUnlocked = secureStorage.isStorageUnlocked();
      const isSetup = await secureStorage.isSetup();
      return { success: true, isUnlocked, isSetup };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }

  private async handleChangeMasterPassword(payload: {
    currentPassword: string;
    newPassword: string;
  }): Promise<unknown> {
    try {
      const { currentPassword, newPassword } = payload;
      if (!currentPassword || !newPassword) {
        return {
          success: false,
          error: 'Both the current and the new PIN or passphrase are required',
        };
      }
      const problem = vaultSecretProblem(newPassword);
      if (problem) return { success: false, error: problem };

      const changed = await secureStorage.changeMasterPassword(currentPassword, newPassword);
      if (!changed) {
        return { success: false, error: 'Failed to change password - check current password' };
      }

      return { success: true, message: 'Master password changed successfully' };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      console.error('Failed to change master password:', error);
      return { success: false, error: message };
    }
  }

  // ==================== BACKUP ENCRYPTION ====================

  private async handleEncryptBackup(payload: { data: string; password: string }): Promise<unknown> {
    try {
      const { data, password } = payload;
      if (checkBackupPassword(password)) {
        return {
          success: false,
          error: `Password must be at least ${MIN_BACKUP_PASSWORD_LENGTH} characters`,
        };
      }
      if (typeof data !== 'string') return { success: false, error: 'Nothing to encrypt' };
      const sealed = await encryptBackup(data, password);
      return {
        success: true,
        encrypted: { data: sealed.ciphertext, iv: sealed.iv, salt: sealed.salt, kdf: sealed.kdf },
      };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }

  /**
   * Decrypt a backup in any format version. The import page passes what
   * readEnvelope() found in the file; a backup this build cannot run the KDF
   * of is answered with code UNSUPPORTED_BACKUP rather than as a wrong password.
   */
  private async handleDecryptBackup(payload: {
    data: string;
    iv: string;
    salt: string;
    password: string;
    kdf?: unknown; // Recorded in a v2 backup; v1 used the default
  }): Promise<unknown> {
    try {
      const { data, iv, salt, password, kdf } = payload || {};
      const decrypted = await decryptBackup(
        { ciphertext: data, iv, salt, kdf: (kdf ?? DEFAULT_BACKUP_KDF) as BackupKdf },
        String(password ?? '')
      );
      return { success: true, data: decrypted };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      const code = error instanceof UnsupportedBackupError ? error.code : undefined;
      return { success: false, error: message, ...(code ? { code } : {}) };
    }
  }

  private async handleSetDebugLogging(payload: { enabled: boolean }): Promise<unknown> {
    try {
      const { enabled } = payload;
      await logger.setDebugEnabled(enabled);
      if (!enabled) await clearWebAuthnLog();
      logger.info(`Debug logging ${enabled ? 'enabled' : 'disabled'}`);
      return { success: true, enabled };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }

  private async handleGetDebugLogging(): Promise<unknown> {
    try {
      const enabled = logger.isDebugEnabled();
      return { success: true, enabled };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }

  private async handleGetWebAuthnFlags(): Promise<unknown> {
    try {
      return { success: true, flags: await loadWebAuthnFlags() };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }

  private async handleSetWebAuthnFlags(payload: { flags: unknown }): Promise<unknown> {
    try {
      // Normalized on the way in, so a malformed value can never reach a
      // ceremony — the caller gets back what was actually stored.
      const flags = await saveWebAuthnFlags(payload?.flags);
      logger.info('WebAuthn ceremony settings updated');
      return { success: true, flags };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }
  private async handleSetAutoLockTimeout(payload: { minutes: number }): Promise<unknown> {
    try {
      secureStorage.setAutoLockTimeout(payload.minutes * 60 * 1000);
      await chrome.storage.local.set({ [AUTO_LOCK_SETTING_KEY]: payload.minutes });
      logger.info(`Auto-lock timeout set to ${payload.minutes} minutes`);
      return { success: true, minutes: payload.minutes };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }

  private async handleGetWebAuthnLog(): Promise<unknown> {
    try {
      return { success: true, logs: await readWebAuthnLog() };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }

  private async handleClearWebAuthnLog(): Promise<unknown> {
    try {
      await clearWebAuthnLog();
      return { success: true };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      return { success: false, error: message };
    }
  }
}

new BackgroundService();
