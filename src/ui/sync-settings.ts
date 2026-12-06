import { SyncDevice } from '../types';
import { initAndLocalize, t } from '../i18n';
import { initTheme } from '../theme';
import { SyncAction } from '../sync/sync-session';
import { BridgeEnd, type SyncOverview } from '../sync/sync-state';
import { ChainMode, PeerSync } from '../sync/sync-v5';
import {
  AlertKind,
  DIVERGENCE_ALERT_MS,
  JournalKind,
  RelayState,
  WRITE_ALERT_MS,
  journalExport,
  type JournalEntry,
  type MonitorReport,
  type SyncAlert,
} from '../sync/sync-monitor';

const STORAGE_KEY = 'sync_config';

interface SyncConfig {
  enabled: boolean;
  chainId: string | null;
  deviceId: string | null;
  deviceName: string | null;
  seedHash: string | null;
}

interface SyncStatusResponse {
  enabled: boolean;
  chainId: string | null;
  deviceId: string | null;
  lastSyncAttempt: number | null;
  lastSyncSuccess: number | null;
  pendingChanges: number;
  connectionStatus: 'disconnected' | 'connecting' | 'connected' | 'error';
  lastError: string | null;
  localPasskeyCount: number;
  syncedPasskeyCount: number;
}

interface DebugLogEntry {
  timestamp: number;
  level: 'info' | 'warn' | 'error' | 'debug';
  category: string;
  message: string;
  data?: unknown;
}

interface SyncDebugInfo {
  chainId?: string;
  deviceId?: string;
  deviceName?: string;
  seedHashPrefix?: string;
  isConnected?: boolean;
  relays?: Array<{ url: string; state: string }>;
  connectedRelayCount?: number;
  subId?: string;
  hasEncryptionKey?: boolean;
  hasSigningKey?: boolean;
  logsCount?: number;
}

/** What GET_SYNC_V5_INFO answers. */
type SyncV5Info =
  | (SyncOverview & { v4RelayKey: string | null; running: boolean })
  | { newer: true };

const BRIDGE_REASON_KEYS: Record<BridgeEnd, string> = {
  [BridgeEnd.Upgraded]: 'syncBridgeReasonUpgraded',
  [BridgeEnd.Expired]: 'syncBridgeReasonExpired',
  [BridgeEnd.User]: 'syncBridgeReasonUser',
  [BridgeEnd.Approval]: 'syncBridgeReasonApproval',
  [BridgeEnd.NewChain]: 'syncBridgeReasonNewChain',
};

const PEER_KEYS: Record<PeerSync, string> = {
  [PeerSync.InSync]: 'syncPeerInSync',
  [PeerSync.Diverged]: 'syncPeerDiverged',
};

let autoRefreshInterval: ReturnType<typeof setInterval> | null = null;

document.addEventListener('DOMContentLoaded', async () => {
  await Promise.all([initAndLocalize(), initTheme()]);
  loadSyncConfig();
  setupEventListeners();
  setupTabNavigation();

  // Auto-refresh sync status every 10s while on the status tab
  autoRefreshInterval = setInterval(() => {
    const statusTab = document.querySelector('[data-tab="status"].active');
    if (statusTab) {
      loadSyncStatus();
    }
  }, 10000);
});

function setupTabNavigation(): void {
  const tabBtns = document.querySelectorAll('.tab-btn');
  tabBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const tabName = (btn as HTMLElement).dataset.tab;
      if (!tabName) return;

      // Update active button
      tabBtns.forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');

      // Update active content
      document.querySelectorAll('.tab-content').forEach((content) => {
        content.classList.remove('active');
      });
      const tabContent = document.getElementById(`tab-${tabName}`);
      if (tabContent) {
        tabContent.classList.add('active');
      }

      // Load debug data when switching to debug tab
      if (tabName === 'debug') {
        loadDebugInfo();
        startAutoRefresh();
      } else {
        stopAutoRefresh();
      }

      // Load devices when switching to devices tab
      if (tabName === 'devices') {
        loadDevicesList();
        void loadSyncV5();
      }

      if (tabName === 'health') {
        void loadMonitor();
      }

      if (tabName === 'chains') {
        void loadChains();
      }
    });
  });
}

function startAutoRefresh(): void {
  stopAutoRefresh();
  autoRefreshInterval = setInterval(() => {
    loadDebugInfo();
  }, 2000);
}

function stopAutoRefresh(): void {
  if (autoRefreshInterval) {
    clearInterval(autoRefreshInterval);
    autoRefreshInterval = null;
  }
}

function setupEventListeners(): void {
  const backBtn = document.getElementById('back-btn') as HTMLButtonElement;
  const addDeviceBtn = document.getElementById('add-device-btn') as HTMLButtonElement;
  const leaveChainBtn = document.getElementById('leave-chain-btn') as HTMLButtonElement;
  const setupSyncBtn = document.getElementById('setup-sync-btn') as HTMLButtonElement;
  const manualSyncBtn = document.getElementById('manual-sync-btn') as HTMLButtonElement;
  const refreshDebugBtn = document.getElementById('refresh-debug-btn') as HTMLButtonElement;
  const clearLogsBtn = document.getElementById('clear-logs-btn') as HTMLButtonElement;

  if (backBtn) {
    backBtn.addEventListener('click', () => {
      window.location.href = chrome.runtime.getURL('popup.html');
    });
  }

  if (addDeviceBtn) {
    addDeviceBtn.addEventListener('click', () => {
      window.open(chrome.runtime.getURL('sync-setup.html'));
    });
  }

  if (leaveChainBtn) {
    leaveChainBtn.addEventListener('click', confirmLeaveChain);
  }

  // The device cards are re-rendered, so their remove buttons are handled here.
  document.getElementById('devices-list')?.addEventListener('click', (event) => {
    const button = (event.target as Element | null)?.closest<HTMLElement>('.device-remove-btn');
    if (!button?.dataset.deviceId) return;
    void confirmRemoveDevice(button.dataset.deviceId, button.dataset.deviceName || '');
  });

  if (setupSyncBtn) {
    setupSyncBtn.addEventListener('click', () => {
      window.location.href = chrome.runtime.getURL('sync-setup.html');
    });
  }

  if (manualSyncBtn) {
    manualSyncBtn.addEventListener('click', triggerManualSync);
  }

  if (refreshDebugBtn) {
    refreshDebugBtn.addEventListener('click', loadDebugInfo);
  }

  if (clearLogsBtn) {
    clearLogsBtn.addEventListener('click', clearDebugLogs);
  }

  document.getElementById('sync-v5-section')?.addEventListener('click', onSyncV5Click);
  document.getElementById('chains-list')?.addEventListener('click', onLeaveChain);
  document.getElementById('collections-list')?.addEventListener('change', onBindingChange);
  document.getElementById('add-chain-form')?.addEventListener('submit', onAddChain);
  document.getElementById('export-journal-btn')?.addEventListener('click', exportJournal);
  document.getElementById('sync-alerts')?.addEventListener('click', (event) => {
    if ((event.target as HTMLElement).closest('#dismiss-alerts-btn')) {
      void dismissAlerts();
    }
  });
}

async function confirmLeaveChain(): Promise<void> {
  const confirmed = confirm(t('syncLeaveConfirm'));

  if (!confirmed) return;

  try {
    const result = await chrome.runtime.sendMessage({
      type: 'LEAVE_SYNC_CHAIN',
    });

    if (result.success) {
      alert(t('syncLeft'));
      window.location.reload();
    } else {
      alert(t('syncLeaveFailed', { error: result.error }));
    }
  } catch (error) {
    alert(t('syncLeaveError', { error: String(error) }));
  }
}

/**
 * Take another device off the list. Every device in a chain holds the same
 * recovery phrase and keys, so this cannot cut it off, and the confirmation
 * says so. Cutting it off means a new chain that only the kept devices
 * join, which is offered once the device is removed.
 */
async function confirmRemoveDevice(deviceId: string, name: string): Promise<void> {
  if (!confirm(t('syncRemoveDeviceConfirm', { name }))) return;

  try {
    const result = await chrome.runtime.sendMessage({ type: 'REMOVE_SYNC_DEVICE', deviceId });
    if (!result?.success) {
      alert(t('syncRemoveDeviceFailed', { error: result?.error ?? t('commonUnknown') }));
      return;
    }
  } catch (error) {
    alert(t('syncRemoveDeviceFailed', { error: String(error) }));
    return;
  }
  await loadDevicesList();

  if (!confirm(t('syncRemoveDeviceNewChain', { name }))) return;
  try {
    const left = await chrome.runtime.sendMessage({ type: 'LEAVE_SYNC_CHAIN' });
    if (!left?.success) {
      alert(t('syncLeaveFailed', { error: left?.error ?? t('commonUnknown') }));
      return;
    }
  } catch (error) {
    alert(t('syncLeaveError', { error: String(error) }));
    return;
  }
  window.location.href = chrome.runtime.getURL('sync-setup.html');
}

async function triggerManualSync(): Promise<void> {
  const btn = document.getElementById('manual-sync-btn') as HTMLButtonElement;
  if (btn) {
    btn.disabled = true;
    btn.textContent = t('popupSyncing');
  }

  try {
    await chrome.runtime.sendMessage({ type: 'TRIGGER_SYNC' });
    await new Promise((resolve) => setTimeout(resolve, 1000));
    await loadSyncStatus();
  } catch (error) {
    console.error('Manual sync failed:', error);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = t('optionsSyncNow');
    }
  }
}

async function loadSyncConfig(): Promise<void> {
  try {
    const result = await chrome.storage.local.get(STORAGE_KEY);
    const config = result[STORAGE_KEY] as SyncConfig | undefined;

    if (!config || !config.enabled) {
      showNotSynced();
    } else {
      showSynced(config);
    }
  } catch (error) {
    console.error('Failed to load sync config:', error);
    showNotSynced();
  }
}

function showNotSynced(): void {
  const notSyncedPanel = document.getElementById('not-synced');
  const syncedPanel = document.getElementById('synced-panel');

  if (notSyncedPanel) {
    notSyncedPanel.style.display = 'block';
  }

  if (syncedPanel) {
    syncedPanel.style.display = 'none';
  }
}

function showSynced(config: SyncConfig): void {
  const notSyncedPanel = document.getElementById('not-synced');
  const syncedPanel = document.getElementById('synced-panel');
  const chainIdEl = document.getElementById('chain-id');
  const devicesListEl = document.getElementById('devices-list');

  if (notSyncedPanel) {
    notSyncedPanel.style.display = 'none';
  }

  if (syncedPanel) {
    syncedPanel.style.display = 'block';
  }

  if (chainIdEl && config.chainId) {
    chainIdEl.textContent = config.chainId;
  }

  if (devicesListEl) {
    devicesListEl.innerHTML = `<p>${t('syncLoadingDevices')}</p>`;
    loadDevicesList();
  }
  void loadSyncV5();
  void loadMonitor();
  if (!monitorInterval) {
    monitorInterval = setInterval(() => void loadMonitor(), MONITOR_REFRESH_MS);
  }

  loadSyncStatus();
}

async function loadSyncStatus(): Promise<void> {
  try {
    const result = await chrome.runtime.sendMessage({ type: 'GET_SYNC_STATUS' });

    if (!result.success) {
      console.error('Failed to get sync status:', result.error);
      return;
    }

    const status: SyncStatusResponse = result.status;
    updateSyncStatusUI(status);
  } catch (error) {
    console.error('Failed to load sync status:', error);
  }
}

function updateSyncStatusUI(status: SyncStatusResponse): void {
  const connectionEl = document.getElementById('connection-status');
  const localCountEl = document.getElementById('local-count');
  const syncedCountEl = document.getElementById('synced-count');
  const pendingEl = document.getElementById('pending-changes');
  const lastSyncEl = document.getElementById('last-sync');
  const errorEl = document.getElementById('sync-error');

  if (connectionEl) {
    connectionEl.textContent = formatConnectionStatus(status.connectionStatus);
    connectionEl.className = `status-value status-${status.connectionStatus}`;
  }

  if (localCountEl) {
    localCountEl.textContent = String(status.localPasskeyCount);
  }

  if (syncedCountEl) {
    syncedCountEl.textContent = String(status.syncedPasskeyCount);
  }

  if (pendingEl) {
    pendingEl.textContent = String(status.pendingChanges);
    if (status.pendingChanges > 0) {
      pendingEl.classList.add('has-pending');
    } else {
      pendingEl.classList.remove('has-pending');
    }
  }

  if (lastSyncEl) {
    lastSyncEl.textContent = status.lastSyncSuccess
      ? formatLastSeen(status.lastSyncSuccess)
      : t('commonNever');
  }

  if (errorEl) {
    if (status.lastError) {
      errorEl.textContent = status.lastError;
      errorEl.style.display = 'block';
    } else {
      errorEl.style.display = 'none';
    }
  }

  // Show/hide retry button based on error state
  let retryBtn = document.getElementById('retry-sync-btn') as HTMLButtonElement | null;
  if (status.connectionStatus === 'error' || status.pendingChanges > 0) {
    if (!retryBtn) {
      retryBtn = document.createElement('button');
      retryBtn.id = 'retry-sync-btn';
      retryBtn.className = 'btn btn-primary';
      retryBtn.style.cssText = 'margin-top: 8px; width: 100%;';
      retryBtn.textContent = t('syncRetry');
      retryBtn.addEventListener('click', async () => {
        retryBtn!.disabled = true;
        retryBtn!.textContent = t('popupSyncing');
        await chrome.runtime.sendMessage({ type: 'TRIGGER_SYNC' });
        setTimeout(() => {
          loadSyncStatus();
          if (retryBtn) {
            retryBtn.disabled = false;
            retryBtn.textContent = t('syncRetry');
          }
        }, 3000);
      });
      const statusSection = connectionEl?.closest('.status-grid') || errorEl?.parentElement;
      if (statusSection) {
        statusSection.appendChild(retryBtn);
      }
    }
  } else if (retryBtn) {
    retryBtn.remove();
  }
}

function formatConnectionStatus(status: string): string {
  const statusMap: Record<string, string> = {
    disconnected: t('syncDisconnected'),
    connecting: t('syncConnecting'),
    connected: t('syncConnected'),
    error: t('syncError'),
  };
  return statusMap[status] || status;
}

async function loadDevicesList(): Promise<void> {
  try {
    const result = await chrome.runtime.sendMessage({
      type: 'GET_SYNC_CHAIN_INFO',
    });

    if (result.success && result.chainInfo) {
      renderDevicesList(result.chainInfo.devices);
    } else {
      const devicesListEl = document.getElementById('devices-list');
      if (devicesListEl) {
        devicesListEl.innerHTML = `<p>${t('syncFailedDevices')}</p>`;
      }
    }
  } catch (error) {
    console.error('Failed to load devices:', error);
    const devicesListEl = document.getElementById('devices-list');
    if (devicesListEl) {
      devicesListEl.innerHTML = `<p>${t('syncFailedDevices')}</p>`;
    }
  }
}

function renderDevicesList(devices: SyncDevice[]): void {
  const devicesListEl = document.getElementById('devices-list');

  if (!devicesListEl) return;

  if (devices.length === 0) {
    devicesListEl.innerHTML = `<p>${t('syncNoDevicesChain')}</p>`;
    return;
  }

  const listHtml = devices.map((device) => createDeviceCard(device)).join('');
  devicesListEl.innerHTML = listHtml;
}

function createDeviceCard(device: SyncDevice): string {
  const isThisDevice = device.isThisDevice;
  const deviceTypeIcon = getDeviceTypeIcon(device.deviceType);
  const lastSeenText = formatLastSeen(device.lastSeen);
  const badgeClass = isThisDevice ? 'badge this-device' : 'badge';

  return `
    <div class="device-card ${isThisDevice ? 'this-device' : ''}">
      <div class="device-header">
        <div class="device-icon">${deviceTypeIcon}</div>
        <div class="device-info">
          <div class="device-name">${escapeHtml(device.name)}</div>
          <div class="device-meta">
            <span class="device-type">${escapeHtml(formatDeviceType(device.deviceType))}</span>
            <span class="${badgeClass}">${isThisDevice ? t('optionsThisDevice') : t('syncOther')}</span>
          </div>
        </div>
        ${
          !isThisDevice
            ? `<button class="device-remove-btn" data-device-id="${escapeHtml(device.id)}" data-device-name="${escapeHtml(device.name)}" title="${escapeHtml(t('syncRemoveDevice'))}" aria-label="${escapeHtml(t('syncRemoveDevice'))}">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <line x1="18" y1="6" x2="6" y2="18"></line>
                <line x1="6" y1="6" x2="18" y2="18"></line>
              </svg>
            </button>`
            : ''
        }
      </div>
      <div class="device-footer">
        <div class="device-status">
          <svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor">
            <circle cx="12" cy="12" r="6"></circle>
          </svg>
          <span>${t('syncActiveStatus')}</span>
        </div>
        <div class="device-time">${lastSeenText}</div>
      </div>
    </div>
  `;
}

function formatDeviceType(deviceType: string): string {
  const typeMap: Record<string, string> = {
    desktop: t('syncDeviceTypeDesktop'),
    laptop: t('syncDeviceTypeLaptop'),
    mobile: t('syncDeviceTypeMobile'),
    tablet: t('syncDeviceTypeTablet'),
  };
  // Reported by the other device: not necessarily a string.
  return typeMap[String(deviceType ?? '').toLowerCase()] || t('syncDeviceTypeUnknown');
}

function getDeviceTypeIcon(deviceType: string): string {
  const icons: Record<string, string> = {
    desktop:
      '<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="14" rx="2"></rect><line x1="8" y1="21" x2="16" y2="21"></line><line x1="12" y1="17" x2="12" y2="21"></line></svg>',
    laptop:
      '<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="12" rx="2"></rect><line x1="2" y1="20" x2="22" y2="20"></line></svg>',
    mobile:
      '<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="7" y="2" width="10" height="20" rx="2"></rect><line x1="12" y1="18" x2="12" y2="18"></line></svg>',
    tablet:
      '<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="2" width="16" height="20" rx="2"></rect><line x1="12" y1="18" x2="12" y2="18"></line></svg>',
  };

  return icons[String(deviceType ?? '').toLowerCase()] || icons.desktop;
}

function formatLastSeen(timestamp: number): string {
  if (!timestamp) return t('commonUnknown');

  const now = Date.now();
  const diff = now - timestamp;
  const seconds = Math.floor(diff / 1000);
  const minutes = Math.floor(seconds / 60);
  const hours = Math.floor(minutes / 60);
  const days = Math.floor(hours / 24);

  if (seconds < 60) return t('syncJustNow');
  if (minutes < 60) return t('timeMinutesAgo', { count: minutes });
  if (hours < 24) return t('timeHoursAgo', { count: hours });
  return t('timeDaysAgo', { count: days });
}

function escapeHtml(text: string): string {
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML.replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// ==================== SYNC V5 ====================

async function loadSyncV5(): Promise<void> {
  const section = document.getElementById('sync-v5-section');
  if (!section) return;
  try {
    const result = await chrome.runtime.sendMessage({ type: 'GET_SYNC_V5_INFO' });
    const info = result?.success ? (result.info as SyncV5Info | null) : null;
    section.style.display = info ? 'block' : 'none';
    if (info) renderSyncV5(info);
  } catch (error) {
    console.error('Failed to load sync v5 settings:', error);
  }
}

function renderSyncV5(info: SyncV5Info): void {
  const notice = document.getElementById('sync-v5-notice')!;
  const bridgeEl = document.getElementById('sync-v5-bridge')!;
  const approvalEl = document.getElementById('sync-v5-approval')!;
  const devicesEl = document.getElementById('sync-v5-devices')!;
  const keysEl = document.getElementById('sync-v5-keys')!;

  if ('newer' in info) {
    notice.textContent = t('syncV5Newer');
    notice.style.display = 'block';
    [bridgeEl, approvalEl, devicesEl, keysEl].forEach((el) => (el.innerHTML = ''));
    return;
  }
  notice.textContent = info.running ? '' : t('syncNotRunning');
  notice.style.display = info.running ? 'none' : 'block';
  const disabled = info.running ? '' : 'disabled';

  const { bridge } = info;
  const date = new Date(bridge.endsAt).toLocaleDateString();
  const pending = bridge.pending
    ? `<p class="help-text">${escapeHtml(t('syncBridgePending'))}</p>`
    : '';
  bridgeEl.innerHTML = bridge.on
    ? `<p>${escapeHtml(t('syncBridgeOn', { date }))}</p>${pending}
       <p class="help-text">${escapeHtml(t('syncBridgeWaiting', { count: bridge.waiting }))}</p>
       <button class="btn btn-secondary btn-sm" data-sync-action="${SyncAction.EndBridge}" ${disabled}>${escapeHtml(t('syncBridgeStop'))}</button>`
    : `<p>${escapeHtml(t('syncBridgeOff', { reason: t(BRIDGE_REASON_KEYS[bridge.reason] || 'syncBridgeReasonUser') }))}</p>`;

  const self = info.devices.find((device) => device.self);
  const approval = info.mode === ChainMode.Approval;
  approvalEl.innerHTML = approval
    ? `<p>${escapeHtml(t('syncApprovalOn'))}</p>${self?.approved ? '' : `<p class="help-text">${escapeHtml(t('syncApprovalSelfPending'))}</p>`}`
    : `<p>${escapeHtml(t('syncApprovalOff'))}</p>
       <div class="warning-box">${escapeHtml(t('syncApprovalWarning'))}</div>
       <button class="btn btn-secondary btn-sm" data-sync-action="${SyncAction.EnableApproval}" ${disabled}>${escapeHtml(t('syncApprovalEnable'))}</button>`;

  const canManage = approval && self?.approved && info.running;
  // A mistyped recovery phrase joins a chain nobody else is on.
  const alone = info.alone
    ? `<div class="warning-box">${escapeHtml(t('syncAloneWarning'))}</div>`
    : '';
  const cards = info.devices
    .map((device) => {
      const pending = approval && !device.approved;
      const state = device.self
        ? t('optionsThisDevice')
        : pending
          ? t('syncPeerPending')
          : t(device.sync ? PEER_KEYS[device.sync] : 'syncPeerUnknown');
      const action =
        !canManage || device.self ? null : pending ? SyncAction.Approve : SyncAction.Evict;
      const label = action === SyncAction.Approve ? t('syncApprove') : t('syncEvict');
      return `
        <div class="device-card ${device.self ? 'this-device' : ''}">
          <div class="device-header">
            <div class="device-info">
              <div class="device-name">${escapeHtml(device.name)}</div>
              <div class="device-meta">
                <span class="device-type">${escapeHtml(device.type)}</span>
                <span class="badge">${escapeHtml(state)}</span>
              </div>
            </div>
            ${action ? `<button class="btn btn-secondary btn-sm" data-sync-action="${action}" data-device-id="${escapeHtml(device.id)}" data-device-name="${escapeHtml(device.name)}">${escapeHtml(label)}</button>` : ''}
          </div>
        </div>`;
    })
    .join('');
  devicesEl.innerHTML = alone + cards;

  const keys = info.devices.map(
    (device) =>
      `<div class="relay-key"><span>${escapeHtml(device.name)}</span> <code>${escapeHtml(device.nostr)}</code></div>`
  );
  if (info.v4RelayKey) {
    keys.unshift(
      `<div class="relay-key"><span>${escapeHtml(t('syncRelayKeyChain'))}</span> <code>${escapeHtml(info.v4RelayKey)}</code></div>`
    );
  }
  keysEl.innerHTML = keys.join('');
}

// Every v5 control carries its action, and a device id when it acts on one.
async function onSyncV5Click(event: Event): Promise<void> {
  const button = (event.target as HTMLElement).closest<HTMLButtonElement>('[data-sync-action]');
  if (!button) return;
  const action = button.dataset.syncAction as SyncAction;
  const deviceId = button.dataset.deviceId || '';

  const confirmations: Partial<Record<SyncAction, string>> = {
    [SyncAction.EndBridge]: t('syncBridgeStopConfirm'),
    [SyncAction.EnableApproval]: t('syncApprovalWarning'),
    [SyncAction.Evict]: t('syncEvictConfirm', { name: button.dataset.deviceName || deviceId }),
  };
  const question = confirmations[action];
  if (question && !confirm(question)) return;

  button.disabled = true;
  try {
    const result = await chrome.runtime.sendMessage({
      type: 'SYNC_V5_ACTION',
      payload: { action, deviceId },
    });
    if (!result?.success) {
      alert(t('syncActionFailed', { error: result?.error || '' }));
    }
  } finally {
    await loadSyncV5();
  }
}

// ==================== CHAINS ====================
// Extra chains beside the default, and which chains carry each collection.

/** What GET_SYNC_CHAINS answers. */
interface ChainInfo {
  chainId: string;
  label: string;
  isDefault: boolean;
  deviceName: string;
  running: boolean;
  connected: boolean;
  lastError: string;
  devices: number;
  lastSync: number | null;
}

interface CollectionInfo {
  id: string;
  name: string;
  chains: string[];
}

let chainNames = new Map<string, string>();

function chainName(chain: ChainInfo): string {
  if (chain.label) return chain.label;
  return chain.isDefault
    ? t('syncChainDefault')
    : t('syncChainUnnamed', { id: chain.chainId.slice(0, 8) });
}

async function loadChains(): Promise<void> {
  const result = await chrome.runtime.sendMessage({ type: 'GET_SYNC_CHAINS' });
  if (!result?.success) return;
  const chains = result.chains as ChainInfo[];
  chainNames = new Map(chains.map((chain) => [chain.chainId, chainName(chain)]));
  renderChains(chains);
  renderCollections(chains, result.collections as CollectionInfo[], result.locked === true);
}

function renderChains(chains: ChainInfo[]): void {
  const list = document.getElementById('chains-list')!;
  list.innerHTML = chains
    .map((chain) => {
      const meta = [
        chain.isDefault ? t('syncChainDefault') : '',
        chain.connected ? t('syncRelayOpen') : t('syncRelayClosed'),
        t('syncChainDevices', { count: chain.devices }),
        chain.lastSync
          ? t('syncChainLastSync', { time: new Date(chain.lastSync).toLocaleString() })
          : '',
        chain.lastError,
      ].filter(Boolean);
      const leave = chain.isDefault
        ? ''
        : `<button class="btn btn-secondary btn-sm" data-leave-chain="${escapeHtml(chain.chainId)}">${escapeHtml(t('syncChainLeave'))}</button>`;
      return `
        <div class="device-card">
          <div class="device-header">
            <div class="device-info">
              <div class="device-name">${escapeHtml(chainName(chain))}</div>
              <div class="device-meta">${meta.map((item) => `<span class="badge">${escapeHtml(item)}</span>`).join(' ')}</div>
            </div>
            ${leave}
          </div>
        </div>`;
    })
    .join('');
}

function renderCollections(
  chains: ChainInfo[],
  collections: CollectionInfo[],
  locked: boolean
): void {
  const list = document.getElementById('collections-list')!;
  if (locked || collections.length === 0) {
    list.innerHTML = `<p class="help-text">${escapeHtml(t(locked ? 'syncCollectionsLocked' : 'syncCollectionsEmpty'))}</p>`;
    return;
  }
  list.innerHTML = collections
    .map((collection) => {
      const boxes = chains
        .map((chain) => {
          const checked = collection.chains.includes(chain.chainId) ? 'checked' : '';
          return `<label class="radio-label"><input type="checkbox" data-folder-id="${escapeHtml(collection.id)}" data-folder-name="${escapeHtml(collection.name)}" data-chain-id="${escapeHtml(chain.chainId)}" ${checked} /> ${escapeHtml(chainName(chain))}</label>`;
        })
        .join('');
      const names = collection.chains.map((id) => chainNames.get(id) || id.slice(0, 8));
      const note =
        names.length > 1
          ? `<div class="warning-box">${escapeHtml(t('syncCollectionBridge', { chains: names.join(', ') }))}</div>`
          : names.length === 0
            ? `<p class="help-text">${escapeHtml(t('syncCollectionLocal'))}</p>`
            : '';
      return `
        <div class="device-card">
          <div class="device-name">${escapeHtml(collection.name)}</div>
          <div class="device-meta">${boxes}</div>
          ${note}
        </div>`;
    })
    .join('');
}

async function onBindingChange(event: Event): Promise<void> {
  const box = event.target as HTMLInputElement;
  const { folderId, chainId, folderName } = box.dataset;
  if (!folderId || !chainId) return;
  const chain = chainNames.get(chainId) || chainId.slice(0, 8);
  if (!box.checked && !confirm(t('syncUnbindConfirm', { name: folderName || '', chain }))) {
    box.checked = true;
    return;
  }
  const result = await chrome.runtime.sendMessage({
    type: 'BIND_COLLECTION',
    payload: { folderId, chainId, bound: box.checked },
  });
  if (!result?.success) {
    alert(t('syncChainFailed', { error: result?.error || '' }));
  }
  await loadChains();
}

async function onLeaveChain(event: Event): Promise<void> {
  const button = (event.target as HTMLElement).closest<HTMLButtonElement>('[data-leave-chain]');
  if (!button) return;
  const chainId = button.dataset.leaveChain!;
  if (
    !confirm(t('syncChainLeaveConfirm', { name: chainNames.get(chainId) || chainId.slice(0, 8) }))
  ) {
    return;
  }
  const result = await chrome.runtime.sendMessage({
    type: 'LEAVE_EXTRA_CHAIN',
    payload: { chainId },
  });
  if (!result?.success) {
    alert(t('syncChainFailed', { error: result?.error || '' }));
  }
  await loadChains();
}

async function onAddChain(event: SubmitEvent): Promise<void> {
  event.preventDefault();
  const form = event.target as HTMLFormElement;
  const join = (event.submitter as HTMLButtonElement | null)?.name === 'join';
  const data = new FormData(form);
  const phraseBox = document.getElementById('new-chain-phrase')!;
  const result = await chrome.runtime.sendMessage({
    type: join ? 'JOIN_EXTRA_CHAIN' : 'CREATE_EXTRA_CHAIN',
    payload: {
      label: String(data.get('label') || ''),
      mnemonic: join ? String(data.get('mnemonic') || '') : '',
    },
  });
  if (!result?.success) {
    alert(t('syncChainFailed', { error: result?.error || '' }));
    return;
  }
  form.reset();
  phraseBox.style.display = result.mnemonic ? 'block' : 'none';
  phraseBox.innerHTML = result.mnemonic
    ? `<strong>${escapeHtml(t('syncExtraChainCreated'))}</strong><code>${escapeHtml(result.mnemonic)}</code>`
    : '';
  await loadChains();
}

// ==================== SYNC HEALTH ====================
// Relay health, peers, alerts and the journal. All of it stays on this device.

/** What GET_SYNC_MONITOR answers. */
interface MonitorInfo {
  monitor: MonitorReport | null;
  running?: boolean;
  locked?: boolean;
  legacy?: Array<{ name: string; lastSeen: number }>;
}

type V5Device = SyncOverview['devices'][number];

const MINUTE_MS = 60 * 1000;
const MONITOR_REFRESH_MS = 10000;

const RELAY_STATE_KEYS: Record<RelayState, string> = {
  [RelayState.Open]: 'syncRelayOpen',
  [RelayState.Connecting]: 'syncRelayConnecting',
  [RelayState.Closed]: 'syncRelayClosed',
};

const JOURNAL_KEYS: Record<JournalKind, string> = {
  [JournalKind.DeviceJoined]: 'syncJournalDeviceJoined',
  [JournalKind.DeviceEvicted]: 'syncJournalDeviceEvicted',
  [JournalKind.EpochRotated]: 'syncJournalEpochRotated',
  [JournalKind.SnapshotPublished]: 'syncJournalPublished',
  [JournalKind.SnapshotMerged]: 'syncJournalMerged',
  [JournalKind.ConflictsResolved]: 'syncJournalConflicts',
  [JournalKind.RelayRejected]: 'syncJournalRejected',
  [JournalKind.DivergenceDetected]: 'syncJournalDiverged',
  [JournalKind.DivergenceCleared]: 'syncJournalConverged',
};

let monitorInterval: ReturnType<typeof setInterval> | null = null;
let lastJournal: JournalEntry[] = [];

async function loadMonitor(): Promise<void> {
  try {
    const [monitorResult, v5Result] = await Promise.all([
      chrome.runtime.sendMessage({ type: 'GET_SYNC_MONITOR' }),
      chrome.runtime.sendMessage({ type: 'GET_SYNC_V5_INFO' }),
    ]);
    if (!monitorResult?.success) return;
    const info = monitorResult as MonitorInfo;
    const v5 = v5Result?.success ? (v5Result.info as SyncV5Info | null) : null;
    const devices = v5 && !('newer' in v5) ? v5.devices : [];
    renderAlerts(info.monitor?.alerts ?? [], devices);
    renderHealth(info, devices);
  } catch (error) {
    console.error('Failed to load sync health:', error);
  }
}

// Journal entries carry an id prefix; the roster gives the name.
function deviceName(id: string, devices: V5Device[]): string {
  return devices.find((device) => device.id.startsWith(id))?.name || id.slice(0, 8);
}

function alertText(alert: SyncAlert, devices: V5Device[]): string {
  const name = deviceName(alert.device || '', devices);
  switch (alert.kind) {
    case AlertKind.DeviceJoined:
      return t('syncAlertJoined', { name });
    case AlertKind.Divergence:
      return t('syncAlertDiverged', { name, minutes: DIVERGENCE_ALERT_MS / MINUTE_MS });
    case AlertKind.NoWrites:
      return t('syncAlertNoWrites', { minutes: WRITE_ALERT_MS / MINUTE_MS });
  }
}

function renderAlerts(alerts: SyncAlert[], devices: V5Device[]): void {
  const el = document.getElementById('sync-alerts');
  if (!el) return;
  el.style.display = alerts.length > 0 ? 'flex' : 'none';
  // Only the new-device alerts are dismissed; the others clear themselves.
  const dismiss = alerts.some((alert) => alert.kind === AlertKind.DeviceJoined)
    ? `<button id="dismiss-alerts-btn" class="btn btn-secondary btn-sm">${escapeHtml(t('syncAlertDismiss'))}</button>`
    : '';
  el.innerHTML =
    alerts
      .map((alert) => `<div class="warning-box">${escapeHtml(alertText(alert, devices))}</div>`)
      .join('') + dismiss;
}

function renderHealth(info: MonitorInfo, devices: V5Device[]): void {
  const relaysEl = document.getElementById('sync-health-relays');
  const devicesEl = document.getElementById('sync-health-devices');
  const journalEl = document.getElementById('sync-journal');
  if (!relaysEl || !devicesEl || !journalEl) return;

  const report = info.monitor;
  lastJournal = report?.journal ?? [];
  const relays = report?.relays ?? [];
  relaysEl.innerHTML =
    relays.length > 0
      ? relays.map(relayRow).join('')
      : `<p class="help-text">${escapeHtml(t('syncHealthNoRelays'))}</p>`;

  const peers = report?.peers ?? {};
  const rows = devices
    .filter((device) => !device.self)
    .map((device) => {
      const seen = peers[device.id];
      const meta = [
        t(device.sync ? PEER_KEYS[device.sync] : 'syncPeerUnknown'),
        seen ? t('syncDeviceLastSeen', { time: formatLastSeen(seen.at) }) : '',
        seen ? t('syncDeviceProtocol', { version: seen.v }) : '',
      ];
      return healthRow(device.name, meta);
    });
  for (const device of info.legacy ?? []) {
    const meta = [
      t('syncDeviceLegacy'),
      t('syncDeviceLastSeen', { time: formatLastSeen(device.lastSeen) }),
    ];
    rows.push(healthRow(device.name, meta));
  }
  devicesEl.innerHTML =
    rows.join('') || `<p class="help-text">${escapeHtml(t('syncNoDevicesChain'))}</p>`;

  if (info.locked) {
    journalEl.innerHTML = `<pre class="empty">${escapeHtml(t('syncJournalLocked'))}</pre>`;
    return;
  }
  journalEl.innerHTML =
    lastJournal.length > 0
      ? `<div class="log-container">${[...lastJournal]
          .reverse()
          .map((entry) => journalRow(entry, devices))
          .join('')}</div>`
      : `<pre class="empty">${escapeHtml(t('syncJournalEmpty'))}</pre>`;
}

function healthRow(title: string, meta: string[]): string {
  const badges = meta
    .filter(Boolean)
    .map((text) => `<span class="badge">${escapeHtml(text)}</span>`)
    .join('');
  return `
    <div class="device-card sync-health-row">
      <div class="device-info">
        <div class="device-name">${escapeHtml(title)}</div>
        <div class="device-meta">${badges}</div>
      </div>
    </div>`;
}

function relayRow(relay: MonitorReport['relays'][number]): string {
  const meta = [t(RELAY_STATE_KEYS[relay.state])];
  if (relay.sent > 0) {
    meta.push(t('syncRelayAckRate', { accepted: relay.accepted, sent: relay.sent }));
  }
  if (relay.rttMs !== null) {
    meta.push(t('syncRelayLatency', { ms: relay.rttMs }));
  }
  if (relay.lastAcceptedAt) {
    meta.push(t('syncRelayLastAccepted', { time: formatLastSeen(relay.lastAcceptedAt) }));
  }
  if (relay.lastRejection) {
    const { at, reason } = relay.lastRejection;
    meta.push(t('syncRelayLastRejection', { time: formatLastSeen(at), reason }));
  }
  return healthRow(relay.url, meta);
}

function journalRow(entry: JournalEntry, devices: V5Device[]): string {
  const text = t(JOURNAL_KEYS[entry.kind], {
    device: deviceName(entry.device || '', devices),
    relay: entry.relay || '',
    reason: entry.reason || '',
    epoch: entry.epoch ?? 0,
    passkeys: entry.passkeys ?? 0,
    totp: entry.totp ?? 0,
    folders: entry.folders ?? 0,
    deletions: entry.deletions ?? 0,
    conflicts: entry.conflicts ?? 0,
    minutes: DIVERGENCE_ALERT_MS / MINUTE_MS,
  });
  const repeat = entry.repeat ? ` (${t('syncJournalRepeat', { count: entry.repeat })})` : '';
  const time = new Date(entry.at).toLocaleString();
  return `<div class="log-entry log-info"><span class="log-time">${escapeHtml(time)}</span> <span class="log-msg">${escapeHtml(text + repeat)}</span></div>`;
}

function exportJournal(): void {
  const blob = new Blob([journalExport(lastJournal)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `fenko-vault-sync-journal-${new Date().toISOString().slice(0, 10)}.json`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}

async function dismissAlerts(): Promise<void> {
  await chrome.runtime.sendMessage({ type: 'DISMISS_SYNC_ALERTS' });
  await loadMonitor();
}

async function loadDebugInfo(): Promise<void> {
  const debugInfoEl = document.getElementById('debug-info');
  const debugLogsEl = document.getElementById('debug-logs');

  try {
    // Device names, relay URLs and errors come from relays and other
    // devices, so the panel is filled as text, never as markup.
    const infoResult = await chrome.runtime.sendMessage({ type: 'GET_SYNC_DEBUG_INFO' });
    if (debugInfoEl) {
      if (infoResult.success) {
        showPre(debugInfoEl, formatDebugInfo(infoResult.debugInfo));
      } else {
        showPre(debugInfoEl, `${t('syncError')}: ${infoResult.error}`, 'error');
      }
    }

    // Load debug logs
    const logsResult = await chrome.runtime.sendMessage({ type: 'GET_SYNC_DEBUG_LOGS' });
    if (debugLogsEl) {
      if (logsResult.success) {
        debugLogsEl.innerHTML = formatDebugLogs(logsResult.logs);
      } else {
        showPre(debugLogsEl, `${t('syncError')}: ${logsResult.error}`, 'error');
      }
    }
  } catch (error) {
    if (debugInfoEl) {
      showPre(debugInfoEl, `${t('syncConnectionDebug')}: ${error}`, 'error');
    }
  }
}

/** Replace an element's content with a <pre> holding `text` as text. */
function showPre(container: HTMLElement, text: string, className = ''): void {
  const pre = document.createElement('pre');
  if (className) pre.className = className;
  pre.textContent = text;
  container.replaceChildren(pre);
}

function formatDebugInfo(info: SyncDebugInfo): string {
  const relayLines = (info.relays || []).map((r) => `  ${String(r.state).padEnd(12)} ${r.url}`);

  // Plain text: showPre() puts it in the page with textContent.
  const lines = [
    `Chain ID:        ${info.chainId || 'Not set'}`,
    `Device ID:       ${info.deviceId || 'Not set'}`,
    `Device Name:     ${info.deviceName || 'Not set'}`,
    `Seed Hash:       ${info.seedHashPrefix || 'Not set'}`,
    ``,
    `Connected:       ${info.isConnected ? 'YES' : 'NO'} (${info.connectedRelayCount ?? 0}/${info.relays?.length ?? 0} relays)`,
    `Relays:`,
    ...(relayLines.length > 0 ? relayLines : ['  None']),
    ``,
    `Encryption Key:  ${info.hasEncryptionKey ? 'Derived' : 'Not derived'}`,
    `Signing Key:     ${info.hasSigningKey ? 'Derived' : 'Not derived'}`,
    ``,
    `Total Logs:      ${info.logsCount}`,
  ];

  return lines.join('\n');
}

const LOG_LEVELS = new Set(['info', 'warn', 'error', 'debug']);

function formatDebugLogs(logs: DebugLogEntry[]): string {
  if (!logs || logs.length === 0) {
    return `<pre class="empty">${t('syncNoLogsYet')}</pre>`;
  }

  const logLines = logs
    .slice(-100) // Last 100 logs
    .reverse() // Newest first
    .map((log) => {
      const time = new Date(log.timestamp).toLocaleTimeString();
      const level = LOG_LEVELS.has(log.level) ? log.level : 'info';
      const dataStr = log.data ? ` ${JSON.stringify(log.data)}` : '';
      return `<div class="log-entry log-${level}"><span class="log-time">${escapeHtml(time)}</span> <span class="log-category">[${escapeHtml(String(log.category))}]</span> <span class="log-msg">${escapeHtml(String(log.message))}</span><span class="log-data">${escapeHtml(dataStr)}</span></div>`;
    })
    .join('');

  return `<div class="log-container">${logLines}</div>`;
}

async function clearDebugLogs(): Promise<void> {
  try {
    await chrome.runtime.sendMessage({ type: 'CLEAR_SYNC_DEBUG_LOGS' });
    await loadDebugInfo();
  } catch (error) {
    console.error('Failed to clear logs:', error);
  }
}
