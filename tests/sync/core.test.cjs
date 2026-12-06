// Shared sync core (src/sync/sync-core.ts). Runs under node:test because
// @noble/secp256k1 ships ESM only; tests/sync.test.ts runs it from jest.
const { test, before } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const vm = require('node:vm');
const esbuild = require('esbuild');

// v4 wire constants. These must never change for an existing chain.
const SEED_HASH = 'ab'.repeat(32);
const CHAIN_ID = 'ab'.repeat(16);
const NOSTR_PUBKEY = '6dcb5f210ca6c5c42b7b1dbbcb54932e524a54025970ae4cfc259c9ffceef25a';
const AES_KEY_HEX = '527890d68a7a8cb2d8b4ebfa60aded59f0fb2bc4d519a1c57ba20182249bc426';
const EVENT_KIND = 30078;

let core, keys;

before(async () => {
  const result = await esbuild.build({
    stdin: {
      contents: "export * from './sync-core';\nexport { ChunkCollector } from './transport';",
      resolveDir: path.resolve('src/sync'),
      loader: 'ts',
    },
    bundle: true,
    write: false,
    format: 'iife',
    globalName: 'core',
  });
  const context = vm.createContext({ crypto, TextEncoder, TextDecoder, btoa, atob });
  vm.runInContext(result.outputFiles[0].text, context);
  core = context.core;
  keys = await core.deriveSyncKeys(SEED_HASH, CHAIN_ID);
});

function message(overrides = {}) {
  return {
    type: 'update',
    chainId: CHAIN_ID,
    deviceId: 'peer',
    timestamp: 1,
    payload: {},
    ...overrides,
  };
}

function plain(value) {
  return JSON.parse(JSON.stringify(value));
}

test('derives the same Nostr key as every existing v4 client', () => {
  assert.equal(keys.nostrPublicKey, NOSTR_PUBKEY);
});

test('derives the same AES key as every existing v4 client', async () => {
  // A message sealed with the pinned raw key must open with the derived one.
  const pinned = await crypto.subtle.importKey(
    'raw',
    Buffer.from(AES_KEY_HEX, 'hex'),
    'AES-GCM',
    false,
    ['encrypt']
  );
  const iv = new Uint8Array(12);
  const sealed = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    pinned,
    new TextEncoder().encode(JSON.stringify(message()))
  );
  const wire = JSON.stringify({
    n: Buffer.from(iv).toString('base64'),
    c: Buffer.from(sealed).toString('base64'),
  });
  assert.deepEqual(plain(await core.openMessage(keys.encryptionKey, wire)), message());
});

test('signs snapshots per device and part, presence on the chain address', async () => {
  const snapshot = await core.signSyncEvent(keys, CHAIN_ID, 'dev', 'x', 'update', 2);
  const presence = await core.signSyncEvent(keys, CHAIN_ID, 'dev', 'x', 'announce');

  assert.equal(snapshot.kind, EVENT_KIND);
  assert.deepEqual(plain(snapshot.tags), [
    ['d', `pksync-v4-${CHAIN_ID}-dev-update-2`],
    ['h', CHAIN_ID],
  ]);
  assert.deepEqual(plain(presence.tags), [['d', `pksync-v4-${CHAIN_ID}`]]);
  assert.equal(await core.verifySyncEvent(snapshot, NOSTR_PUBKEY), true);
});

test('rejects tampered, foreign-key and wrong-kind events', async () => {
  const event = await core.signSyncEvent(keys, CHAIN_ID, 'dev', 'x', 'update');

  assert.equal(await core.verifySyncEvent({ ...event, content: 'y' }, NOSTR_PUBKEY), false);
  assert.equal(await core.verifySyncEvent({ ...event, sig: '00'.repeat(64) }, NOSTR_PUBKEY), false);
  assert.equal(await core.verifySyncEvent(event, 'ff'.repeat(32)), false);
  assert.equal(await core.verifySyncEvent({ ...event, kind: 1 }, NOSTR_PUBKEY), false);
});

test('subscribes to recent chain traffic and every retained snapshot', () => {
  const [recent, snapshots] = plain(core.chainFilters(CHAIN_ID, NOSTR_PUBKEY));

  assert.deepEqual(recent.kinds, [EVENT_KIND]);
  assert.deepEqual(recent['#d'], [`pksync-v4-${CHAIN_ID}`]);
  assert.equal(recent.limit, 50);
  assert.ok(recent.since > 0);
  assert.deepEqual(snapshots, { kinds: [EVENT_KIND], authors: [NOSTR_PUBKEY], '#h': [CHAIN_ID] });
});

test('seals bundles in the v4 layout and carries unknown record fields', async () => {
  const passkey = { id: 'p', algorithm: -7, futureField: 'kept' };
  const bundle = await core.sealBundle(keys.encryptionKey, 'dev', {
    passkeys: [passkey],
    totpEntries: [{ id: 't' }],
    deletions: [],
  });

  assert.deepEqual(Object.keys(bundle), [
    'version',
    'deviceId',
    'timestamp',
    'nonce',
    'ciphertext',
    'passkeyCount',
    'totpCount',
  ]);
  assert.equal(bundle.version, '4.0');

  const raw = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: Buffer.from(bundle.nonce, 'base64') },
    keys.encryptionKey,
    Buffer.from(bundle.ciphertext, 'base64')
  );
  assert.deepEqual(Object.keys(JSON.parse(new TextDecoder().decode(raw))), [
    'passkeys',
    'deletions',
    'passkeyIds',
    'totpEntries',
    'totpIds',
    'timestamp',
    'deviceId',
  ]);

  const opened = await core.openBundle(keys.encryptionKey, bundle);
  assert.deepEqual(plain(opened.passkeys), [passkey]);
  await assert.rejects(core.openBundle(keys.encryptionKey, { ...bundle, version: '5.0' }), {
    message: 'Unsupported sync bundle version',
  });
});

test('reads a verified event as own, foreign, undecryptable or a peer message', async () => {
  const self = { chainId: CHAIN_ID, deviceId: 'me' };
  const read = async (msg) => {
    const content = typeof msg === 'string' ? msg : await core.sealMessage(keys.encryptionKey, msg);
    const event = await core.signSyncEvent(keys, CHAIN_ID, 'peer', content);
    return plain(
      await core.readSyncEvent(event, keys.encryptionKey, new core.ChunkCollector(), self)
    );
  };

  assert.equal((await read(message({ deviceId: 'me' }))).kind, 'own');
  assert.equal((await read(message({ chainId: 'other' }))).kind, 'foreign');
  assert.equal((await read('{"n":"AAAA","c":"AAAA"}')).kind, 'undecryptable');
  assert.deepEqual(await read(message()), { kind: 'message', msg: message() });
});

test('dispatch records the device, then routes by type', async () => {
  const bundle = { version: '4.0' };
  const cases = [
    [message({ type: 'announce', payload: { action: 'online' } }), ['device', 'online']],
    [message({ type: 'request', payload: { action: 'sync' } }), ['device', 'request']],
    [message({ type: 'response', payload: { bundle } }), ['device', 'bundle']],
    [message({ type: 'update', payload: { bundle } }), ['device', 'bundle']],
    [message({ type: 'update', payload: {} }), ['device']],
  ];
  for (const [msg, expected] of cases) {
    const calls = [];
    await core.dispatchMessage(msg, {
      device: () => calls.push('device'),
      online: async () => calls.push('online'),
      request: async () => calls.push('request'),
      bundle: async () => calls.push('bundle'),
    });
    assert.deepEqual(calls, expected);
  }
});

test('dispatch ignores presence when the platform has no online handler', async () => {
  const calls = [];
  await core.dispatchMessage(message({ type: 'announce', payload: { action: 'online' } }), {
    device: () => calls.push('device'),
    request: async () => calls.push('request'),
    bundle: async () => calls.push('bundle'),
  });
  assert.deepEqual(calls, ['device']);
});
