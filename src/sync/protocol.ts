export const NOSTR_EVENT_KIND = 30078;
export const SYNC_BUNDLE_VERSION = '4.0';
export const SYNC_SEND_INTERVAL_MS = 10000;
export const SYNC_HEARTBEAT_MS = 300000;
export const SYNC_RECONNECT_MS = 5000;
export const SYNC_LOOKBACK_SECONDS = 3600;
export const MAX_SYNC_EVENTS = 1000;

export const SYNC_KEY_PREFIX = 'pkvault-sync-v4';
export const SYNC_EVENT_PREFIX = 'pksync-v4';

// Sync v5: same seed as v4, separate key and event namespaces.
export const SYNC_V5_BUNDLE_VERSION = '5.0';
export const SYNC_V5_KEY_PREFIX = 'pkvault-sync-v5';
export const SYNC_V5_EVENT_PREFIX = 'pksync-v5';
// Relay-visible chain tags rotate every 30 days.
export const SYNC_V5_TAG_PERIOD_SECONDS = 30 * 24 * 3600;
// A remote clock further ahead than this cannot win a merge.
export const SYNC_V5_MAX_SKEW_MS = 10 * 60 * 1000;
