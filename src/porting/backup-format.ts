/**
 * Fenko Vault backup file format, shared by the browser extension and the
 * mobile app (Android and iOS). Crypto stays with each platform; this module
 * owns the file shapes and the version gate.
 *
 *   v1  plain      { version: '1.0' | 'fenko-vault-android-0.1.0', passkeys, totpEntries, ... }
 *       encrypted  { encrypted: true, version: '1.0', data, iv, salt, algorithm }
 *
 *   v2  plain      { format, formatVersion: 2, app, exportedAt,
 *                    vault: { passkeys, totpEntries, folders?, memberships?, ... } }
 *       encrypted  { format, formatVersion: 2, app, exportedAt,
 *                    encryption: { kdf, hash, iterations, cipher, salt, iv }, ciphertext }
 *
 * v2 has no top-level passkeys/totpEntries and no encrypted/data fields, so a
 * build that only knows v1 does not recognise it. `format` and `formatVersion`
 * are the stable header: every later version keeps them, and a build refuses
 * any formatVersion above the one it supports instead of guessing.
 *
 * Folders exist from v2 on; a v1 file has none, so its records land at the root.
 */

const BACKUP_FORMAT = 'fenko-vault-backup';
const BACKUP_FORMAT_VERSION = 2;

// Upper bound stops a crafted header from hanging the importer.
const MIN_KDF_ITERATIONS = 10_000;
const MAX_KDF_ITERATIONS = 10_000_000;
const KDF_HASHES = ['SHA-256', 'SHA-512'] as const;

type Json = Record<string, unknown>;

/** Who wrote the file. Provenance only; never used to decide how to read it. */
export interface BackupApp {
  platform: string;
  version: string;
}

export interface BackupKdf {
  kdf: 'PBKDF2';
  hash: (typeof KDF_HASHES)[number];
  iterations: number;
  cipher: 'AES-256-GCM';
}

/** Vault records as stored on the writing device. Records pass through untouched. */
export interface BackupVault {
  passkeys: unknown[];
  totpEntries: unknown[];
  deletions?: unknown[];
  /** Folder tree and record filing (see sync/folders.ts). Absent in v1. */
  folders?: unknown[];
  memberships?: unknown[];
  syncConfig?: unknown;
  syncDevices?: unknown;
  customRelays?: unknown;
}

/** The encrypted payload plus everything needed to derive its key. */
export interface SealedBackup {
  ciphertext: string;
  iv: string;
  salt: string;
  kdf: BackupKdf;
}

/** What v1 always used, and what new exports use. */
export const DEFAULT_BACKUP_KDF: BackupKdf = {
  kdf: 'PBKDF2',
  hash: 'SHA-256',
  iterations: 100_000,
  cipher: 'AES-256-GCM',
};

/** The file comes from a newer Fenko Vault. Nothing in it may be imported. */
export class UnsupportedBackupError extends Error {
  constructor() {
    super('This backup was made by a newer version of Fenko Vault.');
    this.name = 'UnsupportedBackupError';
  }
}

function asObject(value: unknown): Json | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Json) : null;
}

function arrayOr(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

/**
 * Whether the document carries the v2+ header, and if so whether this build
 * can read it. A header with a malformed or older version reads as 'invalid'.
 */
function headerOf(doc: Json): 'none' | 'invalid' | 'current' {
  if (doc.format !== BACKUP_FORMAT) {
    return 'none';
  }
  const version = doc.formatVersion;
  if (typeof version === 'number' && version > BACKUP_FORMAT_VERSION) {
    throw new UnsupportedBackupError();
  }
  return version === BACKUP_FORMAT_VERSION ? 'current' : 'invalid';
}

/** Recorded KDF parameters, or null when this build cannot use them. */
export function supportedKdf(value: unknown): BackupKdf | null {
  const kdf = asObject(value);
  if (!kdf || kdf.kdf !== 'PBKDF2' || kdf.cipher !== 'AES-256-GCM') {
    return null;
  }
  const hash = KDF_HASHES.find((name) => name === kdf.hash);
  const iterations = kdf.iterations;
  if (
    !hash ||
    typeof iterations !== 'number' ||
    !Number.isInteger(iterations) ||
    iterations < MIN_KDF_ITERATIONS ||
    iterations > MAX_KDF_ITERATIONS
  ) {
    return null;
  }
  return { kdf: 'PBKDF2', hash, iterations, cipher: 'AES-256-GCM' };
}

export function buildBackup(vault: BackupVault, app: BackupApp) {
  return {
    format: BACKUP_FORMAT,
    formatVersion: BACKUP_FORMAT_VERSION,
    app,
    exportedAt: new Date().toISOString(),
    vault,
  };
}

export function buildEnvelope(sealed: SealedBackup, app: BackupApp) {
  return {
    format: BACKUP_FORMAT,
    formatVersion: BACKUP_FORMAT_VERSION,
    app,
    exportedAt: new Date().toISOString(),
    encryption: { ...sealed.kdf, salt: sealed.salt, iv: sealed.iv },
    ciphertext: sealed.ciphertext,
  };
}

/**
 * The vault inside a plain (or decrypted) backup of any supported version.
 * Null when the document is not a Fenko backup. Throws
 * UnsupportedBackupError for a newer format.
 */
export function readBackup(json: unknown): BackupVault | null {
  const doc = asObject(json);
  if (!doc) {
    return null;
  }

  const header = headerOf(doc);
  if (header === 'current') {
    const vault = asObject(doc.vault);
    return vault
      ? { ...vault, passkeys: arrayOr(vault.passkeys), totpEntries: arrayOr(vault.totpEntries) }
      : null;
  }
  if (header === 'invalid') {
    return null;
  }

  // v1: the extension's '1.0' and Android's 'fenko-vault-android-0.1.0'.
  if (!Array.isArray(doc.passkeys) && !Array.isArray(doc.totpEntries)) {
    return null;
  }
  return {
    passkeys: arrayOr(doc.passkeys),
    totpEntries: arrayOr(doc.totpEntries ?? doc.totp_entries),
    deletions: doc.deletions === undefined ? undefined : arrayOr(doc.deletions),
    syncConfig: doc.syncConfig,
    syncDevices: doc.syncDevices,
    customRelays: doc.customRelays,
  };
}

/**
 * The ciphertext and key parameters of an encrypted backup of any supported
 * version. Null when the document is not an encrypted Fenko backup. Throws
 * UnsupportedBackupError for a newer format or a KDF this build cannot run.
 */
export function readEnvelope(json: unknown): SealedBackup | null {
  const doc = asObject(json);
  if (!doc) {
    return null;
  }

  const header = headerOf(doc);
  if (header === 'current') {
    const encryption = asObject(doc.encryption);
    if (!encryption || typeof doc.ciphertext !== 'string') {
      return null;
    }
    const kdf = supportedKdf(encryption);
    if (!kdf) {
      throw new UnsupportedBackupError();
    }
    if (typeof encryption.salt !== 'string' || typeof encryption.iv !== 'string') {
      return null;
    }
    return { ciphertext: doc.ciphertext, iv: encryption.iv, salt: encryption.salt, kdf };
  }
  if (header === 'invalid') {
    return null;
  }

  // v1 never recorded its KDF; it was always the default.
  if (doc.encrypted === true && doc.data && doc.iv && doc.salt) {
    return {
      ciphertext: String(doc.data),
      iv: String(doc.iv),
      salt: String(doc.salt),
      kdf: DEFAULT_BACKUP_KDF,
    };
  }
  return null;
}
