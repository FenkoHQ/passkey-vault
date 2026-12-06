// Fenko Vault — Options Page

import {
  SUPPORTED_LANGUAGES,
  getStoredLanguage,
  initAndLocalize,
  setStoredLanguage,
  t,
} from '../i18n';
import { SUPPORTED_THEMES, getStoredTheme, initTheme, setStoredTheme } from '../theme';
import {
  DEFAULT_WEBAUTHN_FLAGS,
  normalizeWebAuthnFlags,
  type WebAuthnFlagSettings,
} from '../background/webauthn-settings';
import { FLAG_UP, FLAG_UV, FLAG_BE, FLAG_BS, FLAG_AT } from '../background/cbor';
import {
  EXPORT_FORMATS,
  buildExport,
  passkeyCsvTemplate,
  totpCsvTemplate,
  type ExportFormat,
} from '../porting';
import { checkVaultSecret, type VaultSecretProblem } from '../crypto/vault-secret';
import {
  folderScope,
  folderTree,
  readFolderState,
  FolderErrorCode,
  MAX_FOLDER_DEPTH,
  type FolderNode,
  type FolderState,
} from '../sync/folders';

const DEFAULT_RELAYS = [
  'wss://vaultsync.fenko.nz',
  'wss://relay.damus.io',
  'wss://nos.lol',
  'wss://relay.nostr.band',
];

interface DomainRules {
  mode: 'disabled' | 'all' | 'allowlist' | 'blocklist';
  domains: string[];
  passthroughOnNoPasskey?: boolean;
}

interface SyncStatusResponse {
  enabled: boolean;
  connectionStatus: 'disconnected' | 'connecting' | 'connected' | 'error';
  lastSyncAttempt: number | null;
  lastSyncSuccess: number | null;
  pendingChanges: number;
  localPasskeyCount: number;
  syncedPasskeyCount: number;
  lastError: string | null;
}

interface DebugLogEntry {
  timestamp: number;
  level: 'info' | 'warn' | 'error' | 'debug';
  category: string;
  message: string;
  data?: unknown;
}

// ==================== INIT ====================

document.addEventListener('DOMContentLoaded', async () => {
  await Promise.all([initAndLocalize(), initTheme()]);
  setupNavigation();
  await setupGeneralSettings();
  loadInterceptionSettings();
  loadSyncSettings();
  loadSecuritySettings();
  loadAdvancedSettings();
  loadDeveloperSettings();
  loadExtensionInfo();
  fillExportFormats();
  setupFolders();
});

// ==================== GENERAL ====================

async function setupGeneralSettings(): Promise<void> {
  await Promise.all([setupLanguageSettings(), setupThemeSettings()]);
}

async function setupLanguageSettings(): Promise<void> {
  const select = document.getElementById('language-select') as HTMLSelectElement | null;
  if (!select) return;

  const storedLanguage = await getStoredLanguage();
  select.innerHTML = SUPPORTED_LANGUAGES.map(
    (language) => `<option value="${language.code}">${language.label}</option>`
  ).join('');
  select.value = storedLanguage;

  select.addEventListener('change', async () => {
    await setStoredLanguage(select.value as (typeof SUPPORTED_LANGUAGES)[number]['code']);
    select.disabled = true;
    const hint = select
      .closest('.card')
      ?.querySelector('.card-hint:last-child') as HTMLElement | null;
    if (hint) hint.textContent = t('optionsLanguageSaved');
    window.setTimeout(() => window.location.reload(), 300);
  });
}

async function setupThemeSettings(): Promise<void> {
  const select = document.getElementById('theme-select') as HTMLSelectElement | null;
  if (!select) return;

  const storedTheme = await getStoredTheme();
  select.innerHTML = SUPPORTED_THEMES.map(
    (theme) => `<option value="${theme.code}">${t(theme.labelKey)}</option>`
  ).join('');
  select.value = storedTheme;

  select.addEventListener('change', async () => {
    await setStoredTheme(select.value as (typeof SUPPORTED_THEMES)[number]['code']);
  });
}

// ==================== NAVIGATION ====================

function setupNavigation(): void {
  const navItems = document.querySelectorAll('.nav-item');
  navItems.forEach((item) => {
    item.addEventListener('click', () => {
      const section = item.getAttribute('data-section');
      if (!section) return;

      navItems.forEach((n) => n.classList.remove('active'));
      item.classList.add('active');

      document.querySelectorAll('.section').forEach((s) => s.classList.remove('active'));
      document.getElementById(`section-${section}`)?.classList.add('active');

      // Re-read live state when entering the security section
      if (section === 'security') {
        refreshSecurityStatus();
      }
      if (section === 'folders') {
        void loadFolderSettings();
      }
    });
  });

  // e.g. options.html#folders, from the popup's folder button
  const linked = window.location.hash.slice(1);
  const target = Array.from(navItems).find((item) => item.getAttribute('data-section') === linked);
  (target as HTMLElement | undefined)?.click();
}

// ==================== INTERCEPTION ====================

async function loadInterceptionSettings(): Promise<void> {
  const result = await chrome.storage.local.get('domain_rules');
  const rules = getDomainRules(result.domain_rules);

  // Set radio
  const radio = document.querySelector(
    `input[name="interception-mode"][value="${rules.mode}"]`
  ) as HTMLInputElement | null;
  if (radio) radio.checked = true;

  const passthroughToggle = document.getElementById(
    'passthrough-missing-toggle'
  ) as HTMLInputElement | null;
  if (passthroughToggle) {
    passthroughToggle.checked = rules.passthroughOnNoPasskey !== false;
    passthroughToggle.addEventListener('change', async () => {
      const current = await chrome.storage.local.get('domain_rules');
      const updated = getDomainRules(current.domain_rules);
      updated.passthroughOnNoPasskey = passthroughToggle.checked;
      await chrome.storage.local.set({ domain_rules: updated });
    });
  }

  updateDomainListVisibility(rules.mode);
  renderDomainList(rules.domains);

  // Mode change
  document.querySelectorAll('input[name="interception-mode"]').forEach((input) => {
    input.addEventListener('change', async (e) => {
      const mode = (e.target as HTMLInputElement).value as DomainRules['mode'];
      const current = await chrome.storage.local.get('domain_rules');
      const updated: DomainRules = { ...getDomainRules(current.domain_rules), mode };
      await chrome.storage.local.set({ domain_rules: updated });
      updateDomainListVisibility(mode);
    });
  });

  // Add domain
  const addBtn = document.getElementById('add-domain-btn')!;
  const domainInput = document.getElementById('domain-input') as HTMLInputElement;

  addBtn.addEventListener('click', () => addDomain(domainInput));
  domainInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') addDomain(domainInput);
  });
}

function updateDomainListVisibility(mode: string): void {
  const card = document.getElementById('domain-list-card')!;
  const title = document.getElementById('domain-list-title')!;

  if (mode === 'allowlist' || mode === 'blocklist') {
    card.style.display = 'block';
    title.textContent =
      mode === 'allowlist' ? t('optionsAllowedDomains') : t('optionsBlockedDomains');
  } else {
    card.style.display = 'none';
  }
}

async function addDomain(input: HTMLInputElement): Promise<void> {
  const domain = input.value
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '');
  if (!domain) return;

  const result = await chrome.storage.local.get('domain_rules');
  const rules = getDomainRules(result.domain_rules);

  if (rules.domains.includes(domain)) {
    input.value = '';
    return;
  }

  rules.domains.push(domain);
  await chrome.storage.local.set({ domain_rules: rules });
  input.value = '';
  renderDomainList(rules.domains);
}

async function removeDomain(domain: string): Promise<void> {
  const result = await chrome.storage.local.get('domain_rules');
  const rules = getDomainRules(result.domain_rules);
  rules.domains = rules.domains.filter((d) => d !== domain);
  await chrome.storage.local.set({ domain_rules: rules });
  renderDomainList(rules.domains);
}

function getDomainRules(value: unknown): DomainRules {
  const partial = (value || {}) as Partial<DomainRules>;
  return {
    mode: partial.mode || 'all',
    domains: Array.isArray(partial.domains) ? partial.domains : [],
    passthroughOnNoPasskey: partial.passthroughOnNoPasskey !== false,
  };
}

function renderDomainList(domains: string[]): void {
  const list = document.getElementById('domain-list')!;
  const empty = document.getElementById('domain-empty')!;

  if (domains.length === 0) {
    list.innerHTML = '';
    empty.style.display = 'block';
    return;
  }

  empty.style.display = 'none';
  list.innerHTML = domains
    .map(
      (d) => `
    <div class="domain-item">
      <span>${escapeHtml(d)}</span>
      <button data-domain="${escapeHtml(d)}" title="${escapeHtml(t('commonRemove'))}">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M18 6 6 18"/><path d="m6 6 12 12"/>
        </svg>
      </button>
    </div>`
    )
    .join('');

  list.querySelectorAll('button[data-domain]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const domain = btn.getAttribute('data-domain')!;
      removeDomain(domain);
    });
  });
}

// ==================== SYNC ====================

async function loadSyncSettings(): Promise<void> {
  const response = await sendMessage('GET_SYNC_STATUS');
  const notConfigured = document.getElementById('sync-not-configured')!;
  const configured = document.getElementById('sync-configured')!;

  // GET_SYNC_STATUS returns { success, status: { enabled, deviceId, ... } }.
  const status = (response.status as SyncStatusResponse & { deviceId?: string }) || undefined;

  if (!status?.enabled) {
    notConfigured.style.display = 'block';
    configured.style.display = 'none';
    const setupBtn = document.getElementById('sync-setup-btn');
    if (setupBtn && !setupBtn.dataset.wired) {
      setupBtn.dataset.wired = '1';
      setupBtn.addEventListener('click', () => {
        window.open(chrome.runtime.getURL('sync-setup.html'));
      });
    }
    return;
  }

  notConfigured.style.display = 'none';
  configured.style.display = 'block';

  updateSyncStatus(status);

  // Chain info: GET_SYNC_CHAIN_INFO returns { success, chainInfo: { id, devices } }.
  const chainResponse = await sendMessage('GET_SYNC_CHAIN_INFO');
  const chainInfo = chainResponse.chainInfo as {
    id?: string;
    devices?: Array<{ id: string; name: string; isThisDevice?: boolean; lastSeen?: number }>;
  } | null;
  if (chainResponse.success && chainInfo) {
    const chainIdEl = document.getElementById('sync-chain-id')!;
    chainIdEl.textContent = chainInfo.id ? chainInfo.id.substring(0, 16) + '...' : '--';

    const thisDevice = chainInfo.devices?.find((d) => d.isThisDevice);
    const deviceNameEl = document.getElementById('sync-device-name')!;
    deviceNameEl.textContent = thisDevice?.name || '--';

    if (chainInfo.devices) {
      renderSyncDevices(chainInfo.devices, status.deviceId || '');
    }
  }

  // Relays
  loadRelayList();

  // Sync now — guard against re-adding the listener each time this reloads.
  const syncNowBtn = document.getElementById('sync-now-btn')!;
  if (!syncNowBtn.dataset.wired) {
    syncNowBtn.dataset.wired = '1';
    syncNowBtn.addEventListener('click', async () => {
      await sendMessage('TRIGGER_SYNC');
      setTimeout(() => loadSyncSettings(), 1000);
    });
  }
}

function updateSyncStatus(status: SyncStatusResponse): void {
  const badge = document.getElementById('sync-connection-badge')!;
  badge.textContent = formatConnectionStatus(status.connectionStatus);
  badge.className = 'status-badge ' + status.connectionStatus;

  setText('sync-local-count', String(status.localPasskeyCount));
  setText('sync-synced-count', String(status.syncedPasskeyCount));
  setText('sync-pending', String(status.pendingChanges));
  setText('sync-last', status.lastSyncSuccess ? timeAgo(status.lastSyncSuccess) : t('commonNever'));
}

function renderSyncDevices(
  devices: Array<{ id: string; name: string; type?: string; lastSeen?: number }>,
  currentDeviceId: string
): void {
  const list = document.getElementById('sync-devices-list')!;
  if (!devices.length) {
    list.innerHTML = `<p class="empty-hint">${t('optionsNoDevices')}</p>`;
    return;
  }

  list.innerHTML = devices
    .map((d) => {
      const isCurrent = d.id === currentDeviceId;
      return `
      <div class="device-card ${isCurrent ? 'current' : ''}">
        <svg class="device-icon" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <rect width="20" height="14" x="2" y="3" rx="2"/>
          <line x1="8" x2="16" y1="21" y2="21"/>
          <line x1="12" x2="12" y1="17" y2="21"/>
        </svg>
        <div class="device-info">
          <span class="device-name">${escapeHtml(d.name || t('commonUnknown'))}</span>
          <span class="device-meta">${d.lastSeen ? timeAgo(d.lastSeen) : t('commonUnknown')}</span>
        </div>
        ${isCurrent ? `<span class="device-badge">${t('optionsThisDevice')}</span>` : ''}
      </div>`;
    })
    .join('');
}

async function loadRelayList(): Promise<void> {
  const result = await chrome.storage.local.get('custom_relays');
  const relays: string[] = result.custom_relays || DEFAULT_RELAYS;

  // Mark relays with an open connection from debug info
  const debugInfo = await sendMessage('GET_SYNC_DEBUG_INFO');
  const relayStates: Array<{ url: string; state: string }> = debugInfo.debugInfo?.relays || [];
  const connectedRelays = new Set(relayStates.filter((r) => r.state === 'OPEN').map((r) => r.url));

  renderRelayList(relays, connectedRelays);

  const addBtn = document.getElementById('add-relay-btn')!;
  const relayInput = document.getElementById('relay-input') as HTMLInputElement;

  // Guard against re-adding listeners each time the relay list reloads.
  if (!addBtn.dataset.wired) {
    addBtn.dataset.wired = '1';
    addBtn.addEventListener('click', () => addRelay(relayInput));
    relayInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') addRelay(relayInput);
    });
  }
}

function renderRelayList(relays: string[], connectedRelays: Set<string>): void {
  const list = document.getElementById('relay-list')!;
  list.innerHTML = relays
    .map(
      (url) => `
    <div class="relay-item">
      <span class="relay-status ${connectedRelays.has(url) ? 'active' : ''}"></span>
      <span class="relay-url">${escapeHtml(url)}</span>
      <button data-relay="${escapeHtml(url)}" title="${escapeHtml(t('commonRemove'))}">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M18 6 6 18"/><path d="m6 6 12 12"/>
        </svg>
      </button>
    </div>`
    )
    .join('');

  list.querySelectorAll('button[data-relay]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const relay = btn.getAttribute('data-relay')!;
      const result = await chrome.storage.local.get('custom_relays');
      const current: string[] = result.custom_relays || DEFAULT_RELAYS;
      const updated = current.filter((r) => r !== relay);
      if (updated.length === 0) return; // keep at least one
      await chrome.storage.local.set({ custom_relays: updated });
      renderRelayList(updated, connectedRelays);
    });
  });
}

async function addRelay(input: HTMLInputElement): Promise<void> {
  const url = input.value.trim();
  if (!url || !url.startsWith('wss://')) return;

  const result = await chrome.storage.local.get('custom_relays');
  const relays: string[] = result.custom_relays || DEFAULT_RELAYS;

  if (relays.includes(url)) {
    input.value = '';
    return;
  }

  relays.push(url);
  await chrome.storage.local.set({ custom_relays: relays });
  input.value = '';
  renderRelayList(relays, new Set());
}

// ==================== SECURITY ====================

let securityWired = false;

async function loadSecuritySettings(): Promise<void> {
  if (!securityWired) {
    securityWired = true;
    wireSecurityHandlers();
  }
  await refreshSecurityStatus();
}

function secretProblemMessage(problem: VaultSecretProblem): string {
  return problem === 'too-long' ? t('vaultSecretTooLong') : t('optionsPasswordMin');
}

async function refreshSecurityStatus(): Promise<void> {
  const response = await sendMessage('IS_SECURE_STORAGE_UNLOCKED');
  const statusEl = document.getElementById('master-pw-status')!;
  const setForm = document.getElementById('master-pw-set')!;
  const changeForm = document.getElementById('master-pw-change')!;
  const lockBtn = document.getElementById('lock-now-btn')!;

  if (response.isSetup === false) {
    statusEl.textContent = t('optionsNotSet');
    statusEl.className = 'status-badge not-set';
    setForm.hidden = false;
    changeForm.hidden = true;
  } else if (response.isUnlocked) {
    statusEl.textContent = t('optionsUnlocked');
    statusEl.className = 'status-badge unlocked';
    setForm.hidden = true;
    changeForm.hidden = false;
    lockBtn.hidden = false;
  } else {
    statusEl.textContent = t('optionsLocked');
    statusEl.className = 'status-badge locked';
    setForm.hidden = true;
    changeForm.hidden = false;
    lockBtn.hidden = true; // already locked
  }

  const result = await chrome.storage.local.get('auto_lock_timeout');
  const timeout = result.auto_lock_timeout ?? 30;
  (document.getElementById('auto-lock-timeout') as HTMLSelectElement).value = String(timeout);
}

function wireSecurityHandlers(): void {
  const val = (id: string): string => (document.getElementById(id) as HTMLInputElement).value;
  const clear = (...ids: string[]) =>
    ids.forEach((id) => ((document.getElementById(id) as HTMLInputElement).value = ''));
  const showErr = (id: string, msg: string) => {
    const el = document.getElementById(id)!;
    el.textContent = msg;
    el.hidden = false;
  };
  const hideErr = (id: string) => {
    document.getElementById(id)!.hidden = true;
  };

  // Set a new master password (when none exists)
  document.getElementById('set-pw-btn')!.addEventListener('click', async () => {
    hideErr('set-pw-error');
    const pw = val('set-pw');
    const problem = checkVaultSecret(pw);
    if (problem) {
      showErr('set-pw-error', secretProblemMessage(problem));
      return;
    }
    if (pw !== val('set-pw-confirm')) {
      showErr('set-pw-error', t('optionsPasswordsNoMatch'));
      return;
    }
    const resp = await sendMessage('SETUP_MASTER_PASSWORD', { password: pw });
    if (resp.success) {
      clear('set-pw', 'set-pw-confirm');
      await chrome.storage.local.remove('master_password_setup_skipped');
      await refreshSecurityStatus();
    } else {
      showErr('set-pw-error', (resp.error as string) || t('optionsSetupFailed'));
    }
  });

  // Change the existing master password
  document.getElementById('change-pw-btn')!.addEventListener('click', async () => {
    hideErr('change-pw-error');
    const next = val('change-pw-new');
    const problem = checkVaultSecret(next);
    if (problem) {
      showErr('change-pw-error', secretProblemMessage(problem));
      return;
    }
    if (next !== val('change-pw-confirm')) {
      showErr('change-pw-error', t('optionsPasswordsNoMatch'));
      return;
    }
    const resp = await sendMessage('CHANGE_MASTER_PASSWORD', {
      currentPassword: val('change-pw-current'),
      newPassword: next,
    });
    if (resp.success) {
      clear('change-pw-current', 'change-pw-new', 'change-pw-confirm');
      await refreshSecurityStatus();
    } else {
      showErr('change-pw-error', (resp.error as string) || t('optionsWrongPassword'));
    }
  });

  // Remove the master PIN entirely (requires the current PIN)
  document.getElementById('remove-pw-btn')!.addEventListener('click', async () => {
    hideErr('change-pw-error');
    const current = val('change-pw-current');
    if (!current) {
      showErr('change-pw-error', t('optionsRemoveNeedsCurrent'));
      return;
    }
    if (!window.confirm(t('optionsRemoveConfirm'))) {
      return;
    }
    const resp = await sendMessage('REMOVE_MASTER_PASSWORD', { currentPassword: current });
    if (resp.success) {
      clear('change-pw-current', 'change-pw-new', 'change-pw-confirm');
      // Don't nag to set one up again on the popup
      await chrome.storage.local.set({ master_password_setup_skipped: true });
      await refreshSecurityStatus();
    } else {
      showErr('change-pw-error', (resp.error as string) || t('optionsWrongPassword'));
    }
  });

  // Lock now
  document.getElementById('lock-now-btn')!.addEventListener('click', async () => {
    await sendMessage('LOCK_SECURE_STORAGE');
    await refreshSecurityStatus();
  });

  // Auto-lock timeout
  const select = document.getElementById('auto-lock-timeout') as HTMLSelectElement;
  select.addEventListener('change', async () => {
    const minutes = parseInt(select.value, 10);
    await chrome.storage.local.set({ auto_lock_timeout: minutes });
    await sendMessage('SET_AUTO_LOCK_TIMEOUT', { minutes });
  });
}

// ==================== ADVANCED ====================

/** Spell out the flag byte the current settings produce, e.g. "0x45 · UP UV AT". */
function describeFlagByte(byte: number, includeAt: boolean): string {
  const names: string[] = [];
  if (byte & FLAG_UP) names.push('UP');
  if (byte & FLAG_UV) names.push('UV');
  if (byte & FLAG_BE) names.push('BE');
  if (byte & FLAG_BS) names.push('BS');
  if (includeAt) names.push('AT');
  const hex = `0x${byte.toString(16).padStart(2, '0')}`;
  return `${hex} · ${names.join(' ')}`;
}

function flagsPreview(flags: WebAuthnFlagSettings): string {
  let assertion = FLAG_UP;
  if (flags.userVerification === 'always') assertion |= FLAG_UV;
  if (flags.backupEligible) {
    assertion |= FLAG_BE;
    if (flags.backupState) assertion |= FLAG_BS;
  }
  const registration = assertion | FLAG_AT;

  return `${describeFlagByte(registration, true)} ${t('optionsFlagsOnRegister')} / ${describeFlagByte(
    assertion,
    false
  )} ${t('optionsFlagsOnSignIn')}`;
}

async function loadAdvancedSettings(): Promise<void> {
  const uvSelect = document.getElementById('uv-mode') as HTMLSelectElement | null;
  const beToggle = document.getElementById('be-toggle') as HTMLInputElement | null;
  const bsToggle = document.getElementById('bs-toggle') as HTMLInputElement | null;
  const counterSelect = document.getElementById('counter-mode') as HTMLSelectElement | null;
  const aaguidSelect = document.getElementById('aaguid-mode') as HTMLSelectElement | null;
  const attachmentSelect = document.getElementById('attachment-mode') as HTMLSelectElement | null;
  const mlDsaToggle = document.getElementById('mldsa-toggle') as HTMLInputElement | null;
  const resetBtn = document.getElementById('reset-flags-btn');
  if (
    !uvSelect ||
    !beToggle ||
    !bsToggle ||
    !counterSelect ||
    !aaguidSelect ||
    !attachmentSelect ||
    !mlDsaToggle ||
    !resetBtn
  ) {
    return;
  }

  const render = (flags: WebAuthnFlagSettings): void => {
    uvSelect.value = flags.userVerification;
    beToggle.checked = flags.backupEligible;
    // BS without BE is invalid per spec, so the background drops it. Reflect
    // that here rather than leaving a switch on that does nothing.
    bsToggle.checked = flags.backupState;
    bsToggle.disabled = !flags.backupEligible;
    counterSelect.value = flags.signCounter;
    aaguidSelect.value = flags.aaguid;
    attachmentSelect.value = flags.attachment;
    mlDsaToggle.checked = flags.mlDsa === 'on';
    setText('flags-preview', flagsPreview(flags));
  };

  const readInputs = (): WebAuthnFlagSettings =>
    normalizeWebAuthnFlags({
      userVerification: uvSelect.value,
      backupEligible: beToggle.checked,
      backupState: bsToggle.checked,
      signCounter: counterSelect.value,
      attachment: attachmentSelect.value,
      aaguid: aaguidSelect.value,
      mlDsa: mlDsaToggle.checked ? 'on' : 'off',
    });

  let statusTimer: number | undefined;
  const save = async (next: WebAuthnFlagSettings): Promise<void> => {
    const response = await sendMessage('SET_WEBAUTHN_FLAGS', { flags: next });
    render(normalizeWebAuthnFlags(response.flags ?? next));

    setText('flags-status', t('optionsFlagsSaved'));
    window.clearTimeout(statusTimer);
    statusTimer = window.setTimeout(() => setText('flags-status', ''), 2500);
  };

  const stored = await sendMessage('GET_WEBAUTHN_FLAGS');
  render(normalizeWebAuthnFlags(stored.flags));

  [
    uvSelect,
    counterSelect,
    aaguidSelect,
    attachmentSelect,
    beToggle,
    bsToggle,
    mlDsaToggle,
  ].forEach((el) => {
    el.addEventListener('change', () => save(readInputs()));
  });

  resetBtn.addEventListener('click', () => save({ ...DEFAULT_WEBAUTHN_FLAGS }));
}

// ==================== DEVELOPER ====================

async function loadDeveloperSettings(): Promise<void> {
  // Debug toggle
  const debugToggle = document.getElementById('debug-toggle') as HTMLInputElement;
  const debugResponse = await sendMessage('GET_DEBUG_LOGGING');
  debugToggle.checked = debugResponse.enabled;

  debugToggle.addEventListener('change', async () => {
    await sendMessage('SET_DEBUG_LOGGING', { enabled: debugToggle.checked });
  });

  // Storage inspector
  document.getElementById('refresh-storage-btn')!.addEventListener('click', loadStorageInspector);

  // Sync log
  document.getElementById('refresh-sync-log-btn')!.addEventListener('click', loadSyncLog);
  document.getElementById('clear-sync-log-btn')!.addEventListener('click', async () => {
    await sendMessage('CLEAR_SYNC_DEBUG_LOGS');
    loadSyncLog();
  });

  // WebAuthn log
  document.getElementById('refresh-webauthn-log-btn')!.addEventListener('click', loadWebAuthnLog);
  document.getElementById('clear-webauthn-log-btn')!.addEventListener('click', async () => {
    await sendMessage('CLEAR_WEBAUTHN_LOG');
    loadWebAuthnLog();
  });

  // Import & export
  document.getElementById('export-all-btn')!.addEventListener('click', exportAllData);
  document.getElementById('open-import-page-btn')!.addEventListener('click', () => {
    window.open(chrome.runtime.getURL('import.html'));
  });
  document
    .getElementById('options-totp-template-btn')!
    .addEventListener('click', () => downloadTemplate('fenko-mfa-template.csv', totpCsvTemplate()));
  document
    .getElementById('options-passkey-template-btn')!
    .addEventListener('click', () =>
      downloadTemplate('fenko-passkey-template.csv', passkeyCsvTemplate())
    );

  // Danger zone
  document.getElementById('clear-passkeys-btn')!.addEventListener('click', clearPasskeys);
  document.getElementById('factory-reset-btn')!.addEventListener('click', factoryReset);
}

async function loadStorageInspector(): Promise<void> {
  const container = document.getElementById('storage-inspector')!;
  const totalEl = document.getElementById('storage-total')!;

  const data = await chrome.storage.local.get(null);
  const keys = Object.keys(data).sort();
  let totalBytes = 0;

  container.innerHTML = keys
    .map((key) => {
      const json = JSON.stringify(data[key], null, 2);
      const size = new Blob([json]).size;
      totalBytes += size;
      const sizeStr = formatStorageSize(size);

      return `
      <div class="storage-key">
        <div class="storage-key-header" data-key="${escapeHtml(key)}">
          <span class="storage-key-name">${escapeHtml(key)}</span>
          <span class="storage-key-size">${sizeStr}</span>
        </div>
        <div class="storage-key-value" id="storage-val-${escapeHtml(key)}">
          <pre>${escapeHtml(json)}</pre>
        </div>
      </div>`;
    })
    .join('');

  totalEl.textContent = formatStorageSize(totalBytes, true);

  // Toggle expand
  container.querySelectorAll('.storage-key-header').forEach((header) => {
    header.addEventListener('click', () => {
      const key = header.getAttribute('data-key')!;
      const valueEl = document.getElementById(`storage-val-${key}`)!;
      valueEl.classList.toggle('open');
    });
  });
}

async function loadSyncLog(): Promise<void> {
  const container = document.getElementById('sync-log')!;
  const response = await sendMessage('GET_SYNC_DEBUG_LOGS');

  if (!response.logs || response.logs.length === 0) {
    container.innerHTML = `<p class="empty-hint">${t('optionsNoSyncLogs')}</p>`;
    return;
  }

  const logs: DebugLogEntry[] = response.logs.slice(-100).reverse();
  container.innerHTML = logs
    .map(
      (entry) => `
    <div class="log-entry ${entry.level}">
      <span class="log-time">${formatTime(entry.timestamp)}</span>
      <span class="log-category">[${escapeHtml(entry.category)}]</span>
      <span class="log-message">${escapeHtml(entry.message)}${
        entry.data ? ' ' + escapeHtml(JSON.stringify(entry.data)) : ''
      }</span>
    </div>`
    )
    .join('');
}

// The background keeps this log in memory, and only hands it out while the
// vault is unlocked: it says which sites were signed in to.
async function loadWebAuthnLog(): Promise<void> {
  const container = document.getElementById('webauthn-log')!;
  const response = await sendMessage('GET_WEBAUTHN_LOG');
  if (response.code === 'VAULT_LOCKED') {
    container.innerHTML = `<p class="empty-hint">${escapeHtml(t('optionsWebAuthnLogLocked'))}</p>`;
    return;
  }
  const entries = Array.isArray(response.logs) ? (response.logs as DebugLogEntry[]) : [];
  const logs = entries.slice(-100).reverse();

  if (logs.length === 0) {
    container.innerHTML = `<p class="empty-hint">${t('optionsNoWebAuthnLogs')}</p>`;
    return;
  }

  container.innerHTML = logs
    .map(
      (entry) => `
    <div class="log-entry ${escapeHtml(String(entry.level))}">
      <span class="log-time">${formatTime(entry.timestamp)}</span>
      <span class="log-category">[${escapeHtml(entry.category)}]</span>
      <span class="log-message">${escapeHtml(entry.message)}</span>
    </div>`
    )
    .join('');
}

function loadExtensionInfo(): void {
  const manifest = chrome.runtime.getManifest();
  setText('version', `v${manifest.version_name || manifest.version}`);
  setText('about-version', `v${manifest.version_name || manifest.version}`);
  setText('ext-version', manifest.version_name || manifest.version);
  setText('ext-manifest-version', `MV${manifest.manifest_version}`);
  setText('ext-id', chrome.runtime.id);
  setText('ext-permissions', (manifest.permissions || []).join(', '));
}

// ==================== DANGER ZONE ====================

function fillExportFormats(): void {
  const select = document.getElementById('export-format') as HTMLSelectElement | null;
  const hint = document.getElementById('export-format-hint');
  if (!select) return;

  for (const format of EXPORT_FORMATS) {
    const option = document.createElement('option');
    option.value = format.id;
    option.textContent = format.label;
    option.title = format.hint;
    select.appendChild(option);
  }

  const showHint = () => {
    const chosen = EXPORT_FORMATS.find((format) => format.id === select.value);
    if (hint) hint.textContent = chosen?.hint || '';
  };

  select.addEventListener('change', showHint);
  showHint();
}

function downloadTemplate(fileName: string, content: string): void {
  const url = URL.createObjectURL(new Blob([content], { type: 'text/csv' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = fileName;
  link.click();
  URL.revokeObjectURL(url);
}

async function exportAllData(): Promise<void> {
  const select = document.getElementById('export-format') as HTMLSelectElement | null;
  const format = (select?.value || 'fenko-json') as ExportFormat;

  const response = await sendMessage('EXPORT_VAULT');
  if (!response.success) {
    alert(String(response.error || 'Unlock the vault before exporting it.'));
    return;
  }

  if (!confirm(t('optionsExportPlaintextWarning'))) return;

  const file = buildExport(format, {
    passkeys: (response.passkeys || []) as never,
    totpEntries: (response.totpEntries || []) as never,
    folders: response.folders as never,
  });

  const url = URL.createObjectURL(new Blob([file.content], { type: file.mimeType }));
  const a = document.createElement('a');
  a.href = url;
  a.download = file.fileName;
  a.click();
  URL.revokeObjectURL(url);

  if (file.skippedPasskeys > 0) {
    alert(t('optionsExportSkippedPasskeys', { count: file.skippedPasskeys }));
  }
}

async function clearPasskeys(): Promise<void> {
  if (!confirm(`${t('optionsClearConfirm')} ${t('syncDeletionNotice')}`)) {
    return;
  }

  const result = await sendMessage('CLEAR_VAULT');
  if (!result.success) {
    alert(String(result.error || 'Unlock the vault before clearing it.'));
    return;
  }
  alert(t('optionsClearSuccess'));
}

async function factoryReset(): Promise<void> {
  if (!confirm(t('optionsFactoryConfirm'))) return;
  if (!confirm(t('optionsFactoryConfirmAgain'))) return;

  const result = await sendMessage('FACTORY_RESET');
  if (!result.success) {
    alert(String(result.error || 'Factory reset failed.'));
    return;
  }
  alert(t('optionsFactorySuccess'));
}

// ==================== FOLDERS ====================

let folderState: FolderState = { folders: [], memberships: [] };

// Indents a folder option by depth, since <option> ignores CSS padding.
const FOLDER_INDENT = '\u00a0\u00a0\u00a0';
const FOLDER_INDENT_PX = 16;

const FOLDER_ERROR_KEYS: Record<string, string> = {
  [FolderErrorCode.Name]: 'folderErrorName',
  [FolderErrorCode.Missing]: 'folderErrorMissing',
  [FolderErrorCode.Depth]: 'folderErrorDepth',
  [FolderErrorCode.Cycle]: 'folderErrorCycle',
};

function setupFolders(): void {
  const input = document.getElementById('folder-name-input') as HTMLInputElement | null;
  const parent = document.getElementById('folder-parent-select') as HTMLSelectElement | null;
  if (!input || !parent) return;

  const add = async () => {
    const created = await editFolders({
      action: 'create',
      name: input.value,
      parentId: parent.value,
    });
    if (created) input.value = '';
  };
  document.getElementById('add-folder-btn')?.addEventListener('click', () => void add());
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') void add();
  });
  void loadFolderSettings();
}

async function loadFolderSettings(): Promise<void> {
  const response = await sendMessage('LIST_FOLDERS');
  if (!response.success) {
    showFolderError(String(response.error || ''));
    return;
  }
  hideFolderError();
  folderState = readFolderState(response);
  renderFolders();
}

/** Apply one edit in the background; the reply carries the new state. */
async function editFolders(payload: Record<string, unknown>): Promise<boolean> {
  const response = await sendMessage('EDIT_FOLDERS', payload);
  if (!response.success) {
    const key = FOLDER_ERROR_KEYS[String(response.code)];
    showFolderError(key ? t(key, { depth: MAX_FOLDER_DEPTH }) : String(response.error || ''));
    return false;
  }
  hideFolderError();
  folderState = readFolderState(response);
  renderFolders();
  return true;
}

function showFolderError(message: string): void {
  const el = document.getElementById('folder-error');
  if (!el) return;
  el.textContent = message;
  el.hidden = false;
}

function hideFolderError(): void {
  const el = document.getElementById('folder-error');
  if (el) el.hidden = true;
}

/** "Top level" plus each folder that can take a child, indented by depth. */
function parentOptions(nodes: FolderNode[], selected: string): string {
  const options = nodes
    .filter((node) => node.depth < MAX_FOLDER_DEPTH)
    .map(
      (node) =>
        `<option value="${escapeHtml(node.id)}" ${node.id === selected ? 'selected' : ''}>` +
        `${FOLDER_INDENT.repeat(node.depth - 1)}${escapeHtml(node.name)}</option>`
    );
  return [`<option value="">${escapeHtml(t('optionsFolderTopLevel'))}</option>`, ...options].join(
    ''
  );
}

function renderFolders(): void {
  const list = document.getElementById('folder-list');
  const empty = document.getElementById('folder-empty');
  const parent = document.getElementById('folder-parent-select') as HTMLSelectElement | null;
  if (!list || !empty || !parent) return;

  const tree = folderTree(folderState.folders);
  const chosen = parent.value;
  parent.innerHTML = parentOptions(tree, chosen);
  empty.style.display = tree.length === 0 ? 'block' : 'none';

  // A folder cannot move into itself or anything below it.
  list.innerHTML = tree
    .map((node) => {
      const subtree = folderScope(folderState.folders, node.id);
      const targets = tree.filter((item) => !subtree.has(item.id));
      const id = escapeHtml(node.id);
      return `
    <div class="domain-item folder-item">
      <span class="folder-name" style="padding-inline-start: ${(node.depth - 1) * FOLDER_INDENT_PX}px">${escapeHtml(node.name)}</span>
      <select data-move="${id}" title="${escapeHtml(t('optionsFolderMove'))}">${parentOptions(targets, node.parentId ?? '')}</select>
      <button data-rename="${id}">${escapeHtml(t('optionsFolderRename'))}</button>
      <button data-delete="${id}">${escapeHtml(t('commonDelete'))}</button>
    </div>`;
    })
    .join('');

  const nameOf = (id: string) => tree.find((node) => node.id === id)?.name || '';
  list.querySelectorAll<HTMLSelectElement>('select[data-move]').forEach((select) => {
    select.addEventListener('change', async () => {
      const moved = await editFolders({
        action: 'move',
        id: select.dataset.move,
        parentId: select.value,
      });
      if (!moved) renderFolders();
    });
  });
  list.querySelectorAll<HTMLButtonElement>('button[data-rename]').forEach((button) => {
    button.addEventListener('click', () => {
      const id = button.dataset.rename || '';
      const name = prompt(t('optionsFolderRenamePrompt'), nameOf(id));
      if (name !== null) void editFolders({ action: 'rename', id, name });
    });
  });
  list.querySelectorAll<HTMLButtonElement>('button[data-delete]').forEach((button) => {
    button.addEventListener('click', () => {
      const id = button.dataset.delete || '';
      if (confirm(t('optionsFolderDeleteConfirm', { name: nameOf(id) }))) {
        void editFolders({ action: 'delete', id });
      }
    });
  });
}

// ==================== HELPERS ====================

function sendMessage(
  type: string,
  payload?: Record<string, unknown>
): Promise<Record<string, unknown>> {
  return chrome.runtime.sendMessage({ type, payload });
}

function setText(id: string, text: string): void {
  const el = document.getElementById(id);
  if (el) el.textContent = text;
}

function escapeHtml(str: string): string {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML.replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function timeAgo(timestamp: number): string {
  const diff = Date.now() - timestamp;
  const seconds = Math.floor(diff / 1000);
  if (seconds < 60) return t('timeSecondsAgo', { count: seconds });
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return t('timeMinutesAgo', { count: minutes });
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return t('timeHoursAgo', { count: hours });
  const days = Math.floor(hours / 24);
  return t('timeDaysAgo', { count: days });
}

function formatTime(timestamp: number): string {
  return new Date(timestamp).toLocaleTimeString('en-GB', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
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

function formatStorageSize(bytes: number, total = false): string {
  if (bytes > 1024) {
    const kb = (bytes / 1024).toFixed(1);
    return t(total ? 'optionsStorageKilobytesTotal' : 'optionsStorageKilobytes', { count: kb });
  }
  return t(total ? 'optionsStorageBytesTotal' : 'optionsStorageBytes', { count: bytes });
}
