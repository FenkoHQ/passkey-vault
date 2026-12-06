// Sync v5 integration and the v4 bridge, run against the real extension
// SyncService, the background vault adapter and the mobile AndroidSync.
// Runs under node:test (the post-quantum code ships ESM only); jest runs it
// from tests/sync.test.ts.
const { test, before } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { webcrypto } = require('node:crypto');
const esbuild = require('esbuild');

const DAY_MS = 24 * 3600 * 1000;
const ES256 = -7;
const ED25519 = -8;
const ML_DSA_44 = -48;
const ML_DSA_65 = -49;

let stateCode, browserCode, backgroundCode, mobileCode;

before(async () => {
  async function bundle(file, suffix = '', strip = '') {
    let contents = fs.readFileSync(file, 'utf8');
    if (strip) {
      contents = contents.slice(0, contents.lastIndexOf(strip));
    }
    const result = await esbuild.build({
      stdin: {
        contents: contents + suffix,
        resolveDir: path.dirname(path.resolve(file)),
        loader: 'ts',
      },
      bundle: true,
      write: false,
      format: 'iife',
      globalName: 'testExports',
      define: { __APP_VERSION__: '"test"' },
    });
    return result.outputFiles[0].text;
  }
  stateCode = await bundle(
    'src/sync/sync-state.ts',
    "\nexport { SyncSessionV5, SyncAction } from './sync-session';"
  );
  browserCode = await bundle('src/sync/sync-service.ts');
  backgroundCode = await bundle(
    'src/background/background.ts',
    '\nexport { BackgroundService, syncService };',
    'new BackgroundService();'
  );
  mobileCode = await bundle(
    'android/web/src/app.ts',
    '\nrender = () => {}; export { AndroidSync, SyncMonitor, getPasskeys, setPasskeys, getTotpEntries, setTotpEntries, getFolderState, setFolderState, getSyncConfig, configureSync, state };',
    'void boot().catch'
  );
});

function env(code) {
  const storage = new Map();
  const context = vm.createContext({
    crypto: webcrypto,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    ArrayBuffer,
    Buffer,
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
    atob: (s) => Buffer.from(s, 'base64').toString('binary'),
    console,
    navigator: { platform: 'Linux', userAgent: 'test', maxTouchPoints: 0 },
    document: { getElementById: () => null, addEventListener() {} },
    localStorage: {
      getItem: (k) => storage.get(k) ?? null,
      setItem: (k, v) => storage.set(k, v),
      removeItem: (k) => storage.delete(k),
    },
    chrome: {
      runtime: { getURL: (p) => `chrome-extension://test/${p}` },
      storage: {
        local: {
          get: async (keys) =>
            Object.fromEntries([keys].flat().map((k) => [k, structuredClone(storage.get(k))])),
          set: async (o) =>
            Object.entries(o).forEach(([k, v]) => storage.set(k, structuredClone(v))),
          remove: async (keys) => [keys].flat().forEach((k) => storage.delete(k)),
        },
      },
    },
    WebSocket: { OPEN: 1, CONNECTING: 0 },
    setTimeout: () => 0,
    clearTimeout() {},
    setInterval: () => 1,
    clearInterval() {},
  });
  context.window = context;
  vm.runInContext(code, context);
  return { context, storage, api: context.testExports };
}

const CHAIN_ID = 'ab'.repeat(16);
const SEED_HASH = 'ab'.repeat(32);
const config = { enabled: true, chainId: CHAIN_ID, seedHash: SEED_HASH, deviceName: 'Phone' };

function passkey(id, extra = {}) {
  return {
    id,
    credentialId: id,
    rpId: 'example.com',
    privateKey: `key-${id}`,
    createdAt: 1,
    counter: 0,
    ...extra,
  };
}

function plain(value) {
  return JSON.parse(JSON.stringify(value));
}

/** A browser extension device: SyncService over a background vault adapter. */
async function browserDevice(deviceId, { records = [], folders = null, devices = [] } = {}) {
  const e = env(browserCode);
  const bg = env(backgroundCode);
  const owner = Object.create(bg.api.BackgroundService.prototype);
  owner.vaultJobs = Promise.resolve();
  let vault = records;
  owner.loadPasskeys = async () => vault;
  owner.savePasskeys = async (value) => {
    vault = value;
  };
  if (folders) {
    bg.storage.set('vault_folders', folders);
  }
  e.storage.set('sync_devices', {
    id: CHAIN_ID,
    createdAt: 1,
    devices: [{ id: deviceId, isThisDevice: true }, ...devices],
  });

  const s = new e.api.SyncService();
  Object.assign(s, { chainId: CHAIN_ID, deviceId, deviceName: 'Browser', log() {} });
  s.vaultAdapter = owner.syncVaultAdapter();
  return { e, bg, s, vault: () => vault };
}

/** Open v5 on a browser device, as runInitialize does, and derive v4 keys while bridging. */
async function startBrowser(device) {
  const { s } = device;
  s.session = await s.openSession(CHAIN_ID, SEED_HASH);
  if (!s.session || s.session.bridging || s.session.needsWipe) {
    await s.deriveKeys(SEED_HASH);
  }
  if (s.session && !s.session.bridging) {
    await s.stopBridge();
  }
  return device;
}

/** A mobile device; `v5` false is an app from before v5 (v4 only). */
async function mobileDevice(deviceId, { v5 = true, records = [] } = {}) {
  const e = env(mobileCode);
  e.storage.set('sync_config', JSON.stringify({ ...config, deviceId }));
  e.api.setPasskeys(records);
  e.storage.set(
    'sync_devices',
    JSON.stringify({
      id: CHAIN_ID,
      createdAt: 1,
      seedHash: SEED_HASH,
      devices: [{ id: deviceId, isThisDevice: true }],
    })
  );
  const m = new e.api.AndroidSync({ ...config, deviceId });
  if (v5) {
    m.session = await m.openSession();
  }
  if (!m.session || m.session.bridging) {
    await m.deriveKeys();
  }
  return { e, m };
}

/**
 * Collect what a device queues for relays. v4 messages are sealed and signed
 * as the device would; v5 frames come signed already.
 */
function capture(device, kind) {
  const out = [];
  const sync = kind === 'browser' ? device.s : device.m;
  sync.queueFrames = async (item) => out.push(...item.frames);
  const send = async (msg) => {
    const create =
      kind === 'browser' ? sync.createNostrEvent.bind(sync) : sync.createEvent.bind(sync);
    const sealed = await sync.encryptMessage(msg);
    out.push(await create(sealed, msg.type));
  };
  if (kind === 'browser') {
    sync.broadcastMessage = send;
    sync.isConnected = true;
  } else {
    sync.broadcast = send;
    sync.connected = true;
  }
  return out;
}

async function deliver(device, kind, events) {
  for (const event of events) {
    const frame = JSON.stringify(['EVENT', 'sub', event]);
    if (kind === 'browser') {
      await device.s.handleWebSocketMessage(frame, { url: 'test', ws: { send() {} } });
    } else {
      await device.m.handleRelayMessage(frame);
    }
  }
}

function v5Events(events) {
  return events.filter((event) => event.tags.find((t) => t[0] === 'd')[1].startsWith('pksync-v5-'));
}

function v4Events(events) {
  return events.filter((event) => event.tags.find((t) => t[0] === 'd')[1].startsWith('pksync-v4-'));
}

// Array.from: records from a vm context are arrays of another realm.
function ids(records) {
  return Array.from(records, (record) => record.id).sort();
}

// ── Stored state ───────────────────────────────────────────────────────

test('a chain created here starts v5 only; an existing one keeps the bridge', async () => {
  const { api } = env(stateCode);
  const created = await api.createSyncState(SEED_HASH, CHAIN_ID, api.ChainOrigin.Created, 1000);
  assert.equal(created.bridge.on, false);
  assert.equal(created.bridge.reason, api.BridgeEnd.NewChain);

  const existing = await api.createSyncState(SEED_HASH, CHAIN_ID, api.ChainOrigin.Existing, 1000);
  assert.equal(existing.bridge.on, true);
  assert.equal(existing.schema, api.SYNC_STATE_SCHEMA);
  assert.ok(/^[0-9a-f]{32}$/.test(existing.deviceId));
});

test('the bridge ends after 90 days, or once every known v4 device announced v5', async () => {
  const { api } = env(stateCode);
  const since = 1_000_000;
  let state = await api.createSyncState(SEED_HASH, CHAIN_ID, api.ChainOrigin.Existing, since);

  // Nobody else known: only the timer can end it.
  assert.equal(api.checkBridge(state, [], since + 89 * DAY_MS).bridge.on, true);
  const expired = api.checkBridge(state, [], since + 90 * DAY_MS);
  assert.equal(expired.bridge.on, false);
  assert.equal(expired.bridge.reason, api.BridgeEnd.Expired);

  // One of two devices upgraded: still on. Both: off.
  state = api.noteV4Device(state, 'phone', true);
  assert.equal(api.checkBridge(state, ['phone', 'laptop'], since + DAY_MS).bridge.on, true);
  state = api.noteV4Device(state, 'laptop', true);
  const upgraded = api.checkBridge(state, ['phone', 'laptop'], since + DAY_MS);
  assert.equal(upgraded.bridge.reason, api.BridgeEnd.Upgraded);

  // A device that goes back to an older build counts as not upgraded.
  state = api.noteV4Device(state, 'laptop', false);
  assert.equal(api.checkBridge(state, ['phone', 'laptop'], since + DAY_MS).bridge.on, true);

  // Once off it stays off.
  assert.equal(api.checkBridge(upgraded, ['someone-new'], since + 2 * DAY_MS).bridge.on, false);
});

test('a store from a newer build is recognised and never written over', async () => {
  const { api } = env(stateCode);
  const newer = { schema: api.SYNC_STATE_SCHEMA + 1, chainId: CHAIN_ID };
  assert.equal(api.readSyncState(newer, CHAIN_ID).kind, 'newer');
  assert.equal(api.canWriteOver(newer), false);
  assert.equal(api.canWriteOver(undefined), true);
  assert.equal(api.canWriteOver({ schema: api.SYNC_STATE_SCHEMA }), true);
  assert.equal(api.readSyncState({ schema: 1, chainId: 'other' }, CHAIN_ID).kind, 'missing');
});

test('device secrets open with the seed only', async () => {
  const { api } = env(stateCode);
  const state = await api.createSyncState(SEED_HASH, CHAIN_ID, api.ChainOrigin.Existing);
  const secrets = await api.openSecrets(SEED_HASH, state);
  assert.ok(/^[0-9a-f]{64}$/.test(secrets.device.dsa));
  await assert.rejects(api.openSecrets('cd'.repeat(32), state));
  assert.ok(!JSON.stringify(state).includes(secrets.device.dsa));
});

test('only ES256 passkeys travel over the bridge', () => {
  const { api } = env(stateCode);
  const kept = api.bridgePasskeys([
    passkey('old'),
    passkey('es', { algorithm: ES256 }),
    passkey('ed', { algorithm: ED25519 }),
    passkey('pq44', { algorithm: ML_DSA_44 }),
    passkey('pq65', { algorithm: ML_DSA_65 }),
  ]);
  assert.deepEqual(ids(kept), ['es', 'old']);
});

// ── Migration ──────────────────────────────────────────────────────────

test('an updated browser migrates its stored v4 config on start', async () => {
  const device = await browserDevice('browser-1');
  const v4Config = {
    enabled: true,
    chainId: CHAIN_ID,
    deviceId: 'browser-1',
    deviceName: 'Browser',
  };
  device.e.storage.set('sync_config', v4Config);
  const devicesBefore = JSON.stringify(device.e.storage.get('sync_devices'));

  await startBrowser(device);
  const stored = device.e.storage.get('sync_v5');
  assert.equal(stored.chainId, CHAIN_ID);
  assert.equal(stored.bridge.on, true, 'an existing chain keeps v4 running');
  assert.ok(device.s.encryptionKey, 'v4 keys are derived for the bridge');

  // Nothing was removed or rewritten.
  assert.deepEqual(device.e.storage.get('sync_config'), v4Config);
  assert.equal(JSON.stringify(device.e.storage.get('sync_devices')), devicesBefore);

  // Device keys are generated once: the next start keeps the same identity.
  const restarted = await device.s.openSession(CHAIN_ID, SEED_HASH);
  assert.equal(restarted.state.deviceId, stored.deviceId);
  assert.ok(restarted.state.roster.devices[stored.deviceId]);
});

test('an updated mobile app migrates its stored v4 config on start', async () => {
  const { e, m } = await mobileDevice('phone-1');
  const stored = JSON.parse(e.storage.get('sync_v5'));
  assert.equal(stored.bridge.on, true);
  assert.equal(e.api.getSyncConfig().chainId, CHAIN_ID);
  const again = await m.openSession();
  assert.equal(again.state.deviceId, stored.deviceId);
});

test('a build leaves a newer sync store alone and keeps to v4', async () => {
  const device = await browserDevice('browser-1');
  const newer = { schema: 99, chainId: CHAIN_ID, future: true };
  device.e.storage.set('sync_v5', newer);
  await startBrowser(device);
  assert.equal(device.s.session, null);
  assert.ok(device.s.encryptionKey, 'v4 still runs');
  assert.deepEqual(device.e.storage.get('sync_v5'), newer);

  const { e, m } = await mobileDevice('phone-1', { v5: false });
  e.storage.set('sync_v5', JSON.stringify(newer));
  assert.equal(await m.openSession(), null);
  assert.deepEqual(JSON.parse(e.storage.get('sync_v5')), newer);
});

// ── Bridge ─────────────────────────────────────────────────────────────

test('a v4-only device and v5 devices converge through the bridge', async () => {
  // old: an app from before v5. bridge: an updated browser on the same chain.
  // fresh: an updated phone whose bridge has ended, so it speaks v5 only.
  const old = await mobileDevice('old-phone', { v5: false, records: [passkey('a')] });
  const bridge = await startBrowser(
    await browserDevice('browser-1', {
      records: [passkey('b')],
      devices: [{ id: 'old-phone', name: 'Old', deviceType: 'Mobile' }],
    })
  );
  const fresh = await mobileDevice('new-phone', { records: [passkey('c')] });
  await fresh.m.session.endBridge();
  fresh.m.stopBridge();

  const fromOld = capture(old, 'mobile');
  const fromBridge = capture(bridge, 'browser');
  const fromFresh = capture(fresh, 'mobile');

  // v5 between bridge and fresh: enrol, then settle, which shares and requests.
  for (const device of [bridge.s, fresh.m]) {
    await device.session.start();
    await device.session.settle();
  }
  // v4 between old and bridge.
  await old.m.broadcastUpdate();
  await bridge.s.broadcastPasskeyUpdate([], []);

  for (let round = 0; round < 4; round++) {
    const toBridge = [...v4Events(fromOld.splice(0)), ...v5Events(fromFresh.splice(0))];
    const out = fromBridge.splice(0);
    await deliver(bridge, 'browser', toBridge);
    await deliver(old, 'mobile', v4Events(out));
    await deliver(fresh, 'mobile', v5Events(out));
    // The bridge forwards what it merged at its next heartbeat.
    await bridge.s.broadcastPasskeyUpdate([], []);
    await old.m.broadcastUpdate();
    await fresh.m.session.share();
  }

  assert.deepEqual(ids(bridge.vault()), ['a', 'b', 'c']);
  assert.deepEqual(ids(old.e.api.getPasskeys()), ['a', 'b', 'c']);
  assert.deepEqual(ids(fresh.e.api.getPasskeys()), ['a', 'b', 'c']);

  // The fresh phone sent nothing over v4, and the old one reads no v5.
  assert.equal(v4Events(fromFresh).length, 0);
});

test('v5-only data survives a round trip through a v4-only device', async () => {
  const folders = {
    folders: [{ id: 'f1', name: 'Work', parentId: null, createdAt: 1, updatedAt: 1 }],
    memberships: [{ recordKind: 'passkey', recordId: 'b', folderId: 'f1', updatedAt: 1 }],
  };
  const bridge = await startBrowser(
    await browserDevice('browser-1', {
      records: [
        passkey('b', { algorithm: ES256, updatedAt: 1 }),
        passkey('ed', { algorithm: ED25519 }),
        passkey('pq', { algorithm: ML_DSA_65 }),
      ],
      folders,
      devices: [{ id: 'old-phone', name: 'Old', deviceType: 'Mobile' }],
    })
  );
  const old = await mobileDevice('old-phone', { v5: false });
  const fromBridge = capture(bridge, 'browser');
  const fromOld = capture(old, 'mobile');

  // v4 runs once v5 has settled.
  await bridge.s.session.settle();
  await bridge.s.broadcastPasskeyUpdate([], []);
  await deliver(old, 'mobile', v4Events(fromBridge.splice(0)));
  assert.deepEqual(ids(old.e.api.getPasskeys()), ['b'], 'the bridge never sends a non-ES256 key');

  // The old build edits b and, at worst, drops fields it does not know.
  const edited = old.e.api.getPasskeys().map((record) => {
    const copy = { ...record, updatedAt: 5, label: 'renamed' };
    delete copy.algorithm;
    delete copy.hlc;
    return copy;
  });
  old.e.api.setPasskeys(edited);
  await old.m.broadcastUpdate();
  await deliver(bridge, 'browser', v4Events(fromOld.splice(0)));

  const vault = bridge.vault();
  const b = vault.find((record) => record.id === 'b');
  assert.equal(b.label, 'renamed', 'the newer v4 edit wins');
  assert.equal(b.algorithm, ES256, 'the key type survives');
  assert.ok(
    vault.find((record) => record.id === 'ed'),
    'the v5-only passkey survives'
  );
  assert.deepEqual(plain(bridge.bg.storage.get('vault_folders')), folders, 'folders untouched');
});

test('a v4 message that announces v5 from every known device ends the bridge', async () => {
  const bridge = await startBrowser(
    await browserDevice('browser-1', {
      devices: [{ id: 'phone-2', name: 'Phone', deviceType: 'Mobile' }],
    })
  );
  assert.equal(bridge.s.session.bridging, true);
  capture(bridge, 'browser');
  await bridge.s.session.settle();

  // An updated phone still bridging marks its v4 messages.
  const phone = await mobileDevice('phone-2');
  const fromPhone = capture(phone, 'mobile');
  await phone.m.announce();
  assert.equal(fromPhone.length, 1);
  await deliver(bridge, 'browser', fromPhone);

  const stored = bridge.e.storage.get('sync_v5');
  assert.equal(stored.bridge.on, false);
  assert.equal(stored.bridge.reason, 'upgraded');
  assert.equal(bridge.s.encryptionKey, null, 'v4 keys are dropped');
  assert.equal(bridge.s.session.bridging, false);
});

test('a v4 message without the v5 mark keeps the bridge on', async () => {
  const bridge = await startBrowser(
    await browserDevice('browser-1', {
      devices: [{ id: 'old-phone', name: 'Old', deviceType: 'Mobile' }],
    })
  );
  capture(bridge, 'browser');
  await bridge.s.session.settle();
  const old = await mobileDevice('old-phone', { v5: false });
  const fromOld = capture(old, 'mobile');
  await old.m.announce();
  await deliver(bridge, 'browser', fromOld);
  assert.ok(
    bridge.e.storage.get('sync_devices').devices.find((device) => device.id === 'old-phone')
      .lastSeen,
    'the old device was heard'
  );
  assert.equal(bridge.e.storage.get('sync_v5').bridge.on, true);
  assert.ok(bridge.s.encryptionKey);
});

test('the user, or turning on device approval, ends the bridge', async () => {
  const { api } = env(stateCode);
  const user = await startBrowser(await browserDevice('browser-1'));
  await user.s.applySyncAction(api.SyncAction.EndBridge);
  assert.equal(user.e.storage.get('sync_v5').bridge.reason, 'user');
  assert.equal(user.s.encryptionKey, null);

  const approval = await startBrowser(await browserDevice('browser-2'));
  capture(approval, 'browser');
  await approval.s.session.settle();
  await approval.s.applySyncAction(api.SyncAction.EnableApproval);
  const stored = approval.e.storage.get('sync_v5');
  assert.equal(stored.roster.mode, 'approval');
  assert.equal(stored.bridge.reason, 'approval');
  assert.ok(Object.keys(stored.wraps).length > 0);
  assert.equal(approval.s.encryptionKey, null);
});

test('peers report in-sync or diverged from their vault digests', async () => {
  const one = await startBrowser(await browserDevice('browser-1', { records: [passkey('a')] }));
  const two = await mobileDevice('phone-2', { records: [passkey('a')] });
  const fromOne = capture(one, 'browser');
  const fromTwo = capture(two, 'mobile');
  for (const session of [one.s.session, two.m.session]) {
    await session.start();
    await session.settle();
  }
  await deliver(two, 'mobile', v5Events(fromOne.splice(0)));
  await deliver(one, 'browser', v5Events(fromTwo.splice(0)));

  const known = [];
  const overview = one.s.syncOverview(known, null);
  const peer = overview.devices.find((device) => !device.self);
  assert.ok(peer, 'the phone enrolled');
  assert.equal(peer.sync, null, 'no local digest, no verdict');

  // Same vault on both: in sync. One more record here: diverged.
  const digest = Object.values(one.s.session.state.heard)[0];
  assert.equal(one.s.syncOverview(known, digest).devices.find((d) => !d.self).sync, 'in-sync');
  assert.equal(one.s.syncOverview(known, 'other').devices.find((d) => !d.self).sync, 'diverged');
  assert.ok(overview.v4RelayKey, 'the chain key is shown while bridging');
  assert.ok(overview.devices.every((device) => /^[0-9a-f]{64}$/.test(device.nostr)));
});

test('v5 carries folders and key types, and reads early snapshots once the author enrols', async () => {
  const folders = {
    folders: [{ id: 'f1', name: 'Work', parentId: null, createdAt: 1, updatedAt: 1 }],
    memberships: [{ recordKind: 'passkey', recordId: 'ed', folderId: 'f1', updatedAt: 1 }],
  };
  const sender = await startBrowser(
    await browserDevice('browser-1', {
      records: [
        passkey('ed', { algorithm: ED25519 }),
        passkey('pq', { algorithm: ML_DSA_65, privateKey: 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=' }),
      ],
      folders,
    })
  );
  const receiver = await mobileDevice('phone-2');
  const fromSender = capture(sender, 'browser');
  capture(receiver, 'mobile');
  await sender.s.session.start();
  await sender.s.session.settle();
  await receiver.m.session.settle();

  // Deliver the snapshot first: its author is not enrolled here yet.
  const events = v5Events(fromSender.splice(0));
  const isEnrol = (event) => event.tags.find((t) => t[0] === 'd')[1].includes('-enrol-');
  await deliver(
    receiver,
    'mobile',
    events.filter((event) => !isEnrol(event))
  );
  assert.equal(receiver.e.api.getPasskeys().length, 0, 'held until the author enrols');
  await deliver(receiver, 'mobile', events.filter(isEnrol));

  const [ed, pq] = receiver.e.api.getPasskeys();
  assert.equal(ed.id, 'ed');
  assert.equal(ed.algorithm, ED25519);
  // An ML-DSA passkey arrives whole: its seed and its key type.
  assert.equal(pq.id, 'pq');
  assert.equal(pq.algorithm, ML_DSA_65);
  assert.equal(pq.privateKey, 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=');
  assert.deepEqual(plain(receiver.e.api.getFolderState()), folders);
});

// ── Relays, settling and the end of the bridge ─────────────────────────

// All-zero entropy. BIP39's own test phrase ends in 'about', which this
// vault's checksum refuses.
const MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon';

class FakeSocketBase {
  constructor(url) {
    this.url = url;
    this.readyState = 0;
    this.sent = [];
  }
  send(frame) {
    this.sent.push(JSON.parse(frame));
  }
  close() {
    this.readyState = 3;
  }
}

/** Swap a fake socket class into a device's realm; returns every socket it opens. */
function fakeSockets(e) {
  const sockets = [];
  class FakeSocket extends FakeSocketBase {
    constructor(url) {
      super(url);
      sockets.push(this);
    }
  }
  FakeSocket.OPEN = 1;
  FakeSocket.CONNECTING = 0;
  e.context.WebSocket = FakeSocket;
  return sockets;
}

async function ticks(count = 40) {
  for (let i = 0; i < count; i++) {
    await new Promise((resolve) => setImmediate(resolve));
  }
}

async function storeState(device, origin) {
  const { api } = env(stateCode);
  device.e.storage.set('sync_v5', await api.createSyncState(SEED_HASH, CHAIN_ID, origin));
  return device;
}

/** A browser device wired to fake relays, as runInitialize connects it. */
async function relayBrowser(deviceId, { origin, records = [], urls = ['wss://one', 'wss://two'] }) {
  const device = await browserDevice(deviceId, { records });
  if (origin) {
    await storeState(device, origin);
  }
  const sockets = fakeSockets(device.e);
  await startBrowser(device);
  void device.s.connectAll(urls);
  return { ...device, sockets };
}

async function openSocket(socket) {
  socket.readyState = 1;
  socket.onopen();
  await ticks();
}

// Hand a relay frame to the device and wait until it has handled it.
async function relaySays(sync, socket, message) {
  socket.onmessage({ data: JSON.stringify(message) });
  await settled(sync);
}

async function settled(sync) {
  let last;
  while (last !== sync.incoming) {
    last = sync.incoming;
    await last;
  }
  await ticks(5);
}

function v5Sub(socket) {
  return socket.sent.find((frame) => frame[0] === 'REQ' && frame[1].startsWith('v5_'))[1];
}

// Send what is queued, ignoring the relay rate limit, until `done` holds.
// Signing runs on real time, so wait in real time rather than a fixed count.
async function drainUntil(sync, done, timeoutMs = 20000) {
  const until = Date.now() + timeoutMs;
  while (Date.now() < until) {
    if ('flushBroadcast' in sync) {
      sync.lastBroadcastTime = 0;
      await sync.flushBroadcast();
    } else {
      sync.lastSend = 0;
      await sync.flushMessages();
    }
    if (done()) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

function eventsOn(socket) {
  return socket.sent.filter((frame) => frame[0] === 'EVENT').map((frame) => frame[1]);
}

function dTag(event) {
  return event.tags.find((t) => t[0] === 'd')[1];
}

// pksync-v5-<tag>-<slot>-<part>
function slots(events) {
  return v5Events(events).map((event) => dTag(event).split('-')[3]);
}

test('a relay that opens later still gets the v5 enrolment and snapshot', async () => {
  const device = await relayBrowser('browser-1', {
    origin: 'created',
    records: [passkey('a')],
  });
  const [one, two] = device.sockets;
  two.onclose({ code: 1006 });
  await openSocket(one);
  await relaySays(device.s, one, ['EOSE', v5Sub(one)]);
  const hasAll = (socket) => () =>
    ['enrol', 'update'].every((slot) => slots(eventsOn(socket)).includes(slot));
  await drainUntil(device.s, hasAll(one));
  assert.ok(hasAll(one)());

  // Relay two comes back after this device enrolled and shared.
  device.s.connectRelay(device.s.relayConnections[1]);
  const again = device.sockets[2];
  await openSocket(again);
  await drainUntil(device.s, hasAll(again));
  const seen = slots(eventsOn(again));
  assert.ok(seen.includes('enrol'), `enrolment republished, got ${seen}`);
  assert.ok(seen.includes('update'), `snapshot republished, got ${seen}`);
});

test('the mobile app republishes its v5 events on the next relay', async () => {
  const { e, m } = await mobileDevice('phone-1', { records: [passkey('a')] });
  await m.session.endBridge();
  const sockets = fakeSockets(e);
  m.connect();
  await openSocket(sockets[0]);
  await relaySays(m, sockets[0], ['EOSE', m.v5SubId]);
  const hasAll = (socket) => () =>
    ['enrol', 'update'].every((slot) => slots(eventsOn(socket)).includes(slot));
  await drainUntil(m, hasAll(sockets[0]));
  assert.ok(hasAll(sockets[0])());

  // The relay drops; the app moves to the next one.
  sockets[0].onclose();
  m.connect();
  await openSocket(sockets[1]);
  await drainUntil(m, hasAll(sockets[1]));
  const seen = slots(eventsOn(sockets[1]));
  assert.ok(seen.includes('enrol'), `enrolment republished, got ${seen}`);
  assert.ok(seen.includes('update'), `snapshot republished, got ${seen}`);
});

test('a session settles only once every relay has delivered its stored events', async () => {
  const device = await relayBrowser('browser-1', { origin: 'created', records: [passkey('a')] });
  const [one, two] = device.sockets;
  await openSocket(one);
  await openSocket(two);
  await relaySays(device.s, one, ['EOSE', v5Sub(one)]);
  await drainUntil(device.s, () => slots(eventsOn(two)).includes('enrol'));
  assert.equal(device.s.session.settled, false, 'relay two may still hold a roster');
  assert.ok(!slots([...eventsOn(one), ...eventsOn(two)]).includes('update'));

  await relaySays(device.s, two, ['EOSE', v5Sub(two)]);
  await drainUntil(device.s, () => slots(eventsOn(two)).includes('update'));
  assert.equal(device.s.session.settled, true);
  assert.ok(slots(eventsOn(two)).includes('update'));
});

test('a relay that fails counts as settled, so one dead relay cannot stall sync', async () => {
  const device = await relayBrowser('browser-1', { origin: 'created' });
  const [one, two] = device.sockets;
  await openSocket(one);
  await relaySays(device.s, one, ['EOSE', v5Sub(one)]);
  assert.equal(device.s.session.settled, false);
  two.onclose({ code: 1006 });
  await settled(device.s);
  assert.equal(device.s.session.settled, true);
});

test('the v4 bridge sends and reads nothing before v5 settles', async () => {
  const device = await relayBrowser('browser-1', {
    origin: 'existing',
    records: [passkey('a')],
    urls: ['wss://one'],
  });
  const [one] = device.sockets;
  await openSocket(one);
  await drainUntil(device.s, () => slots(eventsOn(one)).includes('enrol'));
  const v4Reqs = () => one.sent.filter((frame) => frame[0] === 'REQ' && frame[1].startsWith('pk_'));
  assert.equal(v4Reqs().length, 0, 'no v4 subscription before settling');
  assert.equal(v4Events(eventsOn(one)).length, 0, 'no v4 event before settling');

  await relaySays(device.s, one, ['EOSE', v5Sub(one)]);
  const v4Update = () => v4Events(eventsOn(one)).some((event) => dTag(event).endsWith('-update-0'));
  await drainUntil(device.s, v4Update);
  assert.equal(v4Reqs().length, 1);
  const kinds = v4Events(eventsOn(one)).map(dTag);
  assert.ok(
    kinds.some((d) => d.endsWith('-update-0')),
    'v4 snapshot after settling'
  );
});

test('ending the bridge replaces this device’s retained v4 snapshots', async () => {
  const { api } = env(stateCode);
  const device = await startBrowser(
    await browserDevice('browser-1', { records: [passkey('a'), passkey('b')] })
  );
  const out = capture(device, 'browser');
  await device.s.session.settle();
  await device.s.broadcastPasskeyUpdate([], []);
  const [published] = v4Events(out);
  assert.ok(dTag(published).endsWith('-browser-1-update-0'));

  await device.s.applySyncAction(api.SyncAction.EndBridge);
  const wipes = v4Events(out).filter((event) => event.content === '{}');
  const addresses = wipes.map(dTag);
  assert.ok(addresses.includes(`pksync-v4-${CHAIN_ID}-browser-1-update-0`), String(addresses));
  assert.ok(addresses.includes(`pksync-v4-${CHAIN_ID}-browser-1-response-0`), String(addresses));
  assert.ok(wipes.every((event) => event.pubkey === published.pubkey));
  assert.equal(device.s.encryptionKey, null, 'v4 keys are dropped after the wipe');

  // An older build reads a wiped address as nothing at all.
  const old = await mobileDevice('old-phone', { v5: false });
  await deliver(old, 'mobile', wipes);
  assert.equal(old.e.api.getPasskeys().length, 0);
});

test('turning on device approval wipes the retained v4 snapshot too', async () => {
  const { api } = env(stateCode);
  const device = await startBrowser(await browserDevice('browser-1', { records: [passkey('a')] }));
  const out = capture(device, 'browser');
  await device.s.session.settle();
  await device.s.applySyncAction(api.SyncAction.EnableApproval);
  const addresses = v4Events(out)
    .filter((event) => event.content === '{}')
    .map(dTag);
  assert.ok(addresses.includes(`pksync-v4-${CHAIN_ID}-browser-1-update-0`), String(addresses));
});

test('a bridge that ended before the wipe was acknowledged is wiped on the next start', async () => {
  const device = await browserDevice('browser-1', { records: [passkey('a')] });
  const { api } = env(stateCode);
  const stored = await api.createSyncState(SEED_HASH, CHAIN_ID, api.ChainOrigin.Existing, 1000);
  // Its 90 days ran out while the device was off.
  device.e.storage.set('sync_v5', stored);
  const sockets = fakeSockets(device.e);
  await startBrowser(device);
  assert.equal(device.s.session.bridging, false);
  void device.s.connectAll(['wss://one']);
  await openSocket(sockets[0]);
  const wiped = () => v4Events(eventsOn(sockets[0])).filter((event) => event.content === '{}');
  await drainUntil(device.s, () => wiped().length >= 2);
  const wipes = wiped();
  assert.ok(wipes.length >= 2, 'update and response addresses are replaced');
  assert.equal(device.e.storage.get('sync_v5').bridge.wiped, undefined);

  for (const event of wipes) {
    await relaySays(device.s, sockets[0], ['OK', event.id, true, '']);
  }
  assert.equal(device.e.storage.get('sync_v5').bridge.wiped, true);
  assert.equal(device.s.encryptionKey, null);
});

test('joining from the extension or the app leaves the bridge undecided', async () => {
  const bg = env(backgroundCode);
  bg.api.syncService.initialize = async () => {};
  bg.api.syncService.requestSync = async () => {};
  const owner = Object.create(bg.api.BackgroundService.prototype);
  owner.vaultJobs = Promise.resolve();
  owner.logSync = () => {};
  const joined = await owner.joinSyncChain('Laptop', MNEMONIC);
  assert.equal(joined.success, true, joined.error);
  const stored = bg.storage.get('sync_v5');
  assert.ok(stored, 'the joiner stores its v5 state');
  assert.equal(stored.bridge.pending, true);

  const phone = env(mobileCode);
  fakeSockets(phone);
  await phone.api.configureSync('Phone', MNEMONIC, false);
  assert.equal(JSON.parse(phone.storage.get('sync_v5')).bridge.pending, true);
});

test('a device joining a chain created on v5 never speaks v4', async () => {
  const creator = await startBrowser(
    await storeState(await browserDevice('browser-1', { records: [passkey('a')] }), 'created')
  );
  const fromCreator = capture(creator, 'browser');
  await creator.s.session.start();
  await creator.s.session.settle();

  const joiner = await startBrowser(await storeState(await browserDevice('browser-2'), 'joined'));
  const fromJoiner = capture(joiner, 'browser');
  await deliver(joiner, 'browser', v5Events(fromCreator));
  await joiner.s.session.settle();
  await joiner.s.broadcastPasskeyUpdate([], []);
  await joiner.s.requestSync();

  const stored = joiner.e.storage.get('sync_v5');
  assert.equal(stored.bridge.on, false);
  assert.equal(stored.bridge.wiped, true, 'it published nothing on v4 to wipe');
  assert.equal(v4Events(fromJoiner).length, 0);
  assert.equal(joiner.s.encryptionKey, null);
  assert.deepEqual(ids(joiner.vault()), ['a']);
});

test('a joiner keeps the bridge when a peer still bridges, or no v5 peer answers', async () => {
  const peer = await startBrowser(await browserDevice('browser-1', { records: [passkey('a')] }));
  const fromPeer = capture(peer, 'browser');
  await peer.s.session.start();
  await peer.s.session.settle();

  const joiner = await startBrowser(await storeState(await browserDevice('browser-2'), 'joined'));
  capture(joiner, 'browser');
  await deliver(joiner, 'browser', v5Events(fromPeer));
  await joiner.s.session.settle();
  let stored = joiner.e.storage.get('sync_v5');
  assert.equal(stored.bridge.on, true);
  assert.equal(stored.bridge.pending, undefined);

  const alone = await startBrowser(await storeState(await browserDevice('browser-3'), 'joined'));
  const fromAlone = capture(alone, 'browser');
  await alone.s.session.settle();
  await alone.s.broadcastPasskeyUpdate([], []);
  stored = alone.e.storage.get('sync_v5');
  assert.equal(stored.bridge.on, true, 'an old chain has no v5 peer to hear from');
  assert.ok(v4Events(fromAlone).length > 0);
});

test('a passkey edit carries a current hybrid logical clock', async () => {
  const bg = env(backgroundCode);
  const service = Object.create(bg.api.BackgroundService.prototype);
  let vault = [passkey('a', { updatedAt: 5 })];
  service.vaultJobs = Promise.resolve();
  service.loadPasskeys = async () => vault;
  service.savePasskeys = async (value) => {
    vault = value;
  };
  service.logWebAuthn = () => {};
  service.noteVaultChange = async () => {};
  const result = await service.handleSetPasskeyBackup({ credentialId: 'a', synced: true });
  assert.equal(result.success, true, result.error);
  const [edited] = vault;
  assert.match(edited.hlc || '', /^[0-9a-f]{12}-[0-9a-f]{4}-\S+$/);
  assert.equal(parseInt(edited.hlc.slice(0, 12), 16), edited.updatedAt);
});

// ── Local sync monitoring ──────────────────────────────────────────────

const SECRET_SITE = 'secret-bank.example';
const SECRET_ACCOUNT = 'alice@example.com';

function secretPasskey(id, extra = {}) {
  return passkey(id, {
    rpId: SECRET_SITE,
    user: { id: 'dXNlcg', name: SECRET_ACCOUNT, displayName: 'Alice' },
    privateKey: `PRIVATE-KEY-${id}`,
    ...extra,
  });
}

function mobileMonitor(device) {
  const { e, m } = device;
  m.monitor = e.api.SyncMonitor.load(null, CHAIN_ID, {
    save: (record) => e.storage.set('sync_journal', JSON.stringify(record)),
  });
  return m.monitor;
}

test('the journal records joins, merges and conflicts on both platforms, and no vault data', async () => {
  const one = await startBrowser(
    await browserDevice('browser-1', { records: [secretPasskey('a')] })
  );
  one.s.monitor = await one.s.openMonitor(CHAIN_ID);
  const two = await mobileDevice('phone-2', {
    records: [
      secretPasskey('a', { updatedAt: 5, privateKey: 'PRIVATE-KEY-newer' }),
      secretPasskey('b'),
    ],
  });
  two.e.api.setTotpEntries([
    {
      id: 't1',
      type: 'totp',
      issuer: SECRET_SITE,
      account: SECRET_ACCOUNT,
      secretB64: 'U0VDUkVU',
      algorithm: 'SHA1',
      digits: 6,
      period: 30,
      counter: 0,
      createdAt: 1,
    },
  ]);
  const phone = mobileMonitor(two);

  const fromOne = capture(one, 'browser');
  const fromTwo = capture(two, 'mobile');
  for (const session of [one.s.session, two.m.session]) {
    await session.start();
    await session.settle();
  }
  await deliver(two, 'mobile', v5Events(fromOne.splice(0)));
  await deliver(one, 'browser', v5Events(fromTwo.splice(0)));
  await one.s.monitor.flush();
  await phone.flush();

  const browserReport = one.s.syncMonitor();
  const phoneId = two.m.session.state.deviceId;
  const browserId = one.s.session.state.deviceId;
  const kinds = browserReport.journal.map((entry) => entry.kind);
  assert.ok(kinds.includes('device-joined'), `joined, got ${kinds}`);
  const merged = browserReport.journal.find((entry) => entry.kind === 'snapshot-merged');
  assert.equal(merged.device, phoneId.slice(0, 8));
  assert.equal(merged.passkeys, 2);
  assert.equal(merged.totp, 1);
  const conflicts = browserReport.journal.find((entry) => entry.kind === 'conflicts-resolved');
  assert.equal(conflicts.conflicts, 1, 'passkey a differed on the two devices');
  assert.deepEqual(plain(browserReport.alerts), [
    { kind: 'device-joined', device: phoneId, since: browserReport.alerts[0].since },
  ]);
  assert.equal(browserReport.peers[phoneId].v, '5.0');

  const phoneReport = two.m.report();
  assert.ok(phoneReport.journal.some((entry) => entry.kind === 'device-joined'));
  assert.ok(phoneReport.peers[browserId]);
  assert.ok(phoneReport.journal.some((entry) => entry.kind === 'snapshot-merged'));

  // What is stored at rest, and what the UI gets, holds no vault data.
  const stored = [
    JSON.stringify(one.bg.storage.get('sync_journal')),
    two.e.storage.get('sync_journal'),
    JSON.stringify(browserReport),
    JSON.stringify(phoneReport),
  ];
  const secrets = [SECRET_SITE, SECRET_ACCOUNT, 'PRIVATE-KEY', 'U0VDUkVU', SEED_HASH];
  secrets.push(
    ...Object.values(one.s.session.state.heard),
    ...Object.values(two.m.session.state.heard)
  );
  assert.ok(stored[0] && stored[0] !== 'undefined', 'the browser journal was stored');
  assert.ok(stored[1], 'the phone journal was stored');
  for (const text of stored) {
    for (const secret of secrets) {
      assert.ok(!text.includes(secret), `"${secret}" leaked into ${text.slice(0, 80)}`);
    }
  }

  one.s.dismissSyncAlerts();
  assert.equal(one.s.syncMonitor().alerts.length, 0);
});

test('relay health counts sends, acks and refusals on the extension', async () => {
  const device = await relayBrowser('browser-1', {
    origin: 'created',
    records: [passkey('a')],
    urls: ['wss://one'],
  });
  device.s.monitor = await device.s.openMonitor(CHAIN_ID);
  const [one] = device.sockets;
  await openSocket(one);
  await relaySays(device.s, one, ['EOSE', v5Sub(one)]);
  await drainUntil(device.s, () => eventsOn(one).length >= 2);
  const [first, second] = eventsOn(one);
  await relaySays(device.s, one, ['OK', first.id, true, '']);
  await relaySays(device.s, one, ['OK', second.id, false, 'rate-limited: slow down']);

  const [relay] = device.s.syncMonitor().relays;
  assert.equal(relay.url, 'wss://one');
  assert.equal(relay.state, 'open');
  assert.ok(relay.sent >= 2);
  assert.equal(relay.accepted, 1);
  assert.equal(relay.rejected, 1);
  assert.ok(relay.rttMs !== null && relay.rttMs >= 0);
  assert.equal(relay.lastRejection.reason, 'rate-limited: slow down');
  const rejected = device.s.syncMonitor().journal.find((entry) => entry.kind === 'relay-rejected');
  assert.deepEqual(plain(rejected), {
    at: rejected.at,
    kind: 'relay-rejected',
    relay: 'one',
    reason: 'rate-limited',
  });

  one.onclose({ code: 1006 });
  assert.equal(device.s.syncMonitor().relays[0].state, 'closed');
});

test('relay health counts sends and acks on the mobile app', async () => {
  const device = await mobileDevice('phone-1', { records: [passkey('a')] });
  const { e, m } = device;
  await m.session.endBridge();
  mobileMonitor(device);
  const sockets = fakeSockets(e);
  m.connect();
  await openSocket(sockets[0]);
  await relaySays(m, sockets[0], ['EOSE', m.v5SubId]);
  await drainUntil(m, () => eventsOn(sockets[0]).length >= 1);
  const [first] = eventsOn(sockets[0]);
  await relaySays(m, sockets[0], ['OK', first.id, true, '']);

  const [relay] = m.report().relays;
  assert.equal(relay.state, 'open');
  assert.ok(relay.sent >= 1);
  assert.equal(relay.accepted, 1);
  assert.equal(relay.lastRejection, null);
});
