// Sync v5 protocol core (src/sync/sync-v5.ts). Runs under node:test because
// @noble/secp256k1 and @noble/post-quantum ship ESM only; tests/sync.test.ts
// runs it from jest.
const { test, before } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const vm = require('node:vm');
const esbuild = require('esbuild');
const fixtures = require('./v5-fixtures.json');

const { seedHash: SEED_HASH, chainId: CHAIN_ID } = fixtures.keys;
const NOW = fixtures.tags[0].now;

let v5, keys, devices;

before(async () => {
  const result = await esbuild.build({
    stdin: {
      contents: [
        "export * from './sync-v5';",
        "export { deriveSyncKeys, verifySyncEvent } from './sync-core';",
        "export { canonical, vaultDigest } from './merge';",
      ].join('\n'),
      resolveDir: path.resolve('src/sync'),
      loader: 'ts',
    },
    bundle: true,
    write: false,
    format: 'iife',
    globalName: 'v5',
  });
  const context = vm.createContext({ crypto, TextEncoder, TextDecoder, btoa, atob });
  vm.runInContext(result.outputFiles[0].text, context);
  v5 = context.v5;
  keys = await v5.deriveChainKeysV5(SEED_HASH, CHAIN_ID);

  // Three seed holders: A, B and C, each with its own device keys.
  devices = ['A', 'B', 'C'].map((name) => v5.loadDevice(v5.createDeviceSecrets(), name, 'test'));
});

function plain(value) {
  return JSON.parse(JSON.stringify(value));
}

/** A chain state for `self` where every device in `members` is enrolled. */
function chainState(self, members = devices, overrides = {}) {
  let roster = v5.createRoster();
  for (const device of members) {
    roster = v5.applyEnrolment(roster, device.card).roster;
  }
  return { keys, self, roster, epochKey: null, settled: true, ...overrides };
}

/** Build, seal and sign one message from `state`, as a single-part event. */
async function publish(state, type, payload = {}, tag = 'tag0') {
  const msg = v5.buildMessageV5(state, type, payload, 1, NOW);
  const address = v5.eventAddressV5(tag, type);
  const content = await v5.sealMessageV5(state, msg, address);
  return v5.signEventV5(state, address, tag, content);
}

function reasonOf(result) {
  return result.kind === 'rejected' ? result.reason : result.kind;
}

// ── Keys ────────────────────────────────────────────────────────────────

test('derives the pinned v5 chain and tag keys from the v4 seed', async () => {
  assert.equal(Buffer.from(keys.tagKey).toString('hex'), fixtures.keys.tagKey);

  // A message sealed under the derived chain key must open under the pinned raw key.
  const pinned = await crypto.subtle.importKey(
    'raw',
    Buffer.from(fixtures.keys.chainKey, 'hex'),
    'AES-GCM',
    false,
    ['encrypt', 'decrypt']
  );
  const state = chainState(devices[0]);
  const event = await publish(state, 'announce', { action: 'online' });
  const pinnedState = { ...chainState(devices[1]), keys: { ...keys, chainKey: pinned } };
  assert.equal(reasonOf(await v5.readEventV5(pinnedState, event)), 'message');
});

test('v5 keys share nothing with the v4 keys from the same seed', async () => {
  const pinned = Object.values(fixtures.keys).filter((value) => value.length === 64);
  assert.equal(new Set(pinned).size, pinned.length);

  // A v4 key cannot open a v5 message.
  const v4 = await v5.deriveSyncKeys(SEED_HASH, CHAIN_ID);
  const event = await publish(chainState(devices[0]), 'announce');
  const v4State = { ...chainState(devices[1]), keys: { ...keys, chainKey: v4.encryptionKey } };
  assert.equal(reasonOf(await v5.readEventV5(v4State, event)), 'decrypt');
  assert.notEqual(devices[0].nostrPublicKey, v4.nostrPublicKey);
});

test('device ids commit to the device keys and match the pinned vector', () => {
  const device = v5.loadDevice(fixtures.device.secrets);
  assert.equal(device.card.id, fixtures.device.id);
  assert.equal(device.card.nostr, fixtures.device.nostr);

  // Fresh devices get distinct keys and ids.
  const ids = new Set(devices.map((d) => d.card.id));
  assert.equal(ids.size, devices.length);

  // A card that claims another device's id is ignored.
  const forged = { ...devices[2].card, id: devices[0].card.id };
  const { event } = v5.applyEnrolment(v5.createRoster(), forged);
  assert.equal(event, null);
});

test('AAD is the canonical form of version, chain, device, epoch and address', () => {
  assert.equal(v5.canonical(fixtures.aad.input), fixtures.aad.canonical);
});

// ── Relay tags ──────────────────────────────────────────────────────────

test('relay tags match the pinned vectors and rotate every 30 days', () => {
  for (const vector of fixtures.tags) {
    assert.equal(v5.tagPeriod(vector.now), vector.period);
    assert.deepEqual(plain(v5.chainTags(keys.tagKey, vector.now)), {
      publish: vector.publish,
      subscribe: vector.subscribe,
    });
  }

  // Next period: the old current tag becomes the previous one.
  const period = 30 * 24 * 3600 * 1000;
  const next = v5.chainTags(keys.tagKey, NOW + period);
  assert.notEqual(next.publish, fixtures.tags[0].publish);
  assert.deepEqual(plain(next.subscribe), [next.publish, fixtures.tags[0].publish]);

  // Republish once per period, after each rotation.
  assert.equal(v5.needsRepublish(null, NOW), true);
  assert.equal(v5.needsRepublish(v5.tagPeriod(NOW), NOW), false);
  assert.equal(v5.needsRepublish(v5.tagPeriod(NOW), NOW + period), true);
  assert.deepEqual(plain(v5.subscriptionV5(next.subscribe)), [
    { kinds: [30078], '#h': plain(next.subscribe) },
  ]);
});

test('nothing the relay sees links a v5 event to the v4 chain', async () => {
  const state = chainState(devices[0]);
  const { publish: tag } = v5.chainTags(keys.tagKey, NOW);
  const event = await publish(state, 'update', { bundle: v5.buildBundleV5(emptyVault()) }, tag);
  const v4 = await v5.deriveSyncKeys(SEED_HASH, CHAIN_ID);

  const visible = JSON.stringify(event);
  assert.equal(visible.includes(CHAIN_ID), false);
  assert.equal(visible.includes(v4.nostrPublicKey), false);
  assert.equal(event.kind, 30078);
  assert.deepEqual(plain(event.tags), [
    ['d', `pksync-v5-${tag}-update-0`],
    ['h', tag],
  ]);
});

// ── Sealing and inner signatures ────────────────────────────────────────

function emptyVault() {
  return {
    passkeys: [],
    totpEntries: [],
    deletions: [],
    folders: { folders: [], memberships: [] },
  };
}

test('a peer reads a sealed, signed message; the sender reads it as its own', async () => {
  const [a, b] = devices;
  const event = await publish(chainState(a), 'heartbeat', { digest: 'ab' });

  const read = await v5.readEventV5(chainState(b), event);
  assert.equal(read.kind, 'message');
  assert.equal(read.msg.deviceId, a.card.id);
  assert.equal(read.msg.payload.digest, 'ab');
  assert.equal(read.msg.v, '5.0');
  assert.equal(reasonOf(await v5.readEventV5(chainState(a), event)), 'own');
});

test('AAD binds the address, device, epoch and chain', async () => {
  const [a, b] = devices;
  const receiver = chainState(b);
  const event = await publish(chainState(a), 'update', { bundle: v5.buildBundleV5(emptyVault()) });
  const envelope = JSON.parse(event.content);

  // Moved to another address under the same tag, re-signed by the same author.
  const moved = await v5.signEventV5(
    chainState(a),
    v5.eventAddressV5('tag0', 'heartbeat'),
    'tag0',
    event.content
  );
  assert.equal(reasonOf(await v5.readEventV5(receiver, moved)), 'decrypt');

  // Moved to another tag.
  const retagged = await v5.signEventV5(
    chainState(a),
    v5.eventAddressV5('tag1', 'update'),
    'tag1',
    event.content
  );
  assert.equal(reasonOf(await v5.readEventV5(receiver, retagged)), 'decrypt');

  // Envelope claims another device.
  const otherDevice = JSON.stringify({ ...envelope, d: b.card.id });
  assert.equal(reasonOf(await v5.readEventV5(receiver, event, otherDevice)), 'decrypt');

  // Another chain whose key happens to be the same.
  const otherChain = { ...receiver, keys: { ...keys, chainId: 'cd'.repeat(16) } };
  assert.equal(reasonOf(await v5.readEventV5(otherChain, event)), 'decrypt');

  // A flipped ciphertext bit.
  const bytes = Buffer.from(envelope.c, 'base64');
  bytes[0] ^= 1;
  const flipped = JSON.stringify({ ...envelope, c: bytes.toString('base64') });
  assert.equal(reasonOf(await v5.readEventV5(receiver, event, flipped)), 'decrypt');

  // Newer protocol versions are refused before decrypting.
  const newer = JSON.stringify({ ...envelope, v: '6.0' });
  assert.equal(reasonOf(await v5.readEventV5(receiver, event, newer)), 'version');
});

test('rejects forged inner signatures and impersonation', async () => {
  const [a, b, c] = devices;
  const receiver = chainState(b);
  const address = v5.eventAddressV5('tag0', 'update');
  const signed = v5.buildMessageV5(chainState(a), 'update', { action: 'x' }, 1, NOW);

  // Payload altered after signing, resealed by a seed holder with A's id.
  const altered = { ...signed, payload: { action: 'y' } };
  const content = await v5.sealMessageV5(chainState(a), altered, address);
  const event = await v5.signEventV5(chainState(a), address, 'tag0', content);
  assert.equal(reasonOf(await v5.readEventV5(receiver, event)), 'signature');

  // C signs as itself but claims to be A: its Nostr key is not A's.
  const claimed = {
    ...v5.buildMessageV5(chainState(c), 'update', {}, 1, NOW),
    deviceId: a.card.id,
  };
  const claimedContent = await v5.sealMessageV5(chainState(c), claimed, address);
  const claimedEvent = await v5.signEventV5(chainState(c), address, 'tag0', claimedContent);
  assert.equal(reasonOf(await v5.readEventV5(receiver, claimedEvent)), 'binding');

  // A signature lifted from another message.
  const other = v5.buildMessageV5(chainState(a), 'update', { action: 'z' }, 1, NOW);
  const lifted = { ...signed, sig: other.sig };
  const liftedEvent = await v5.signEventV5(
    chainState(a),
    address,
    'tag0',
    await v5.sealMessageV5(chainState(a), lifted, address)
  );
  assert.equal(reasonOf(await v5.readEventV5(receiver, liftedEvent)), 'signature');

  // Tampered Nostr event.
  const tampered = { ...event, created_at: event.created_at + 1 };
  assert.equal(reasonOf(await v5.readEventV5(receiver, tampered)), 'signature');
});

test('enrolment adds an unknown device and reports it as joined', async () => {
  const [a, b] = devices;
  const newcomer = v5.loadDevice(v5.createDeviceSecrets(), 'New phone', 'android');
  const receiver = chainState(b, [a, b]);

  const hello = await publish(chainState(newcomer, [newcomer]), 'heartbeat', { digest: 'x' });
  assert.equal(reasonOf(await v5.readEventV5(receiver, hello)), 'unknown-device');

  const enrol = await publish(chainState(newcomer, [newcomer]), 'enrol', { card: newcomer.card });
  const read = await v5.readEventV5(receiver, enrol);
  assert.equal(read.kind, 'message');
  const { roster, event } = v5.applyEnrolment(receiver.roster, read.msg.payload.card);
  assert.equal(event.kind, 'joined');
  assert.equal(event.device.name, 'New phone');

  const after = await v5.readEventV5({ ...receiver, roster }, hello);
  assert.equal(after.kind, 'message');
  assert.equal(v5.applyEnrolment(roster, newcomer.card).event, null);

  // An enrolment whose card does not match its signer is refused.
  const swapped = await publish(chainState(newcomer, [newcomer]), 'enrol', { card: a.card });
  assert.equal(reasonOf(await v5.readEventV5(receiver, swapped)), 'binding');
});

// ── Approval mode ───────────────────────────────────────────────────────

async function approvalChain() {
  const [a, b, c] = devices;
  const start = chainState(a);
  const enabled = await v5.rotateEpoch(start, [a.card.id, b.card.id], NOW);
  const aState = { ...start, roster: enabled.roster, epochKey: enabled.epochKey };

  const bResult = await v5.applyRosterUpdate(chainState(b), plain(enabled.update));
  const cResult = await v5.applyRosterUpdate(chainState(c), plain(enabled.update));
  return {
    a: aState,
    b: { ...chainState(b), roster: bResult.roster, epochKey: bResult.epochKey },
    c: { ...chainState(c), roster: cResult.roster, epochKey: cResult.epochKey },
    bResult,
    cResult,
    update: enabled.update,
  };
}

test('approval mode shares the epoch key only with approved devices', async () => {
  const [a, , c] = devices;
  const chain = await approvalChain();

  assert.equal(chain.bResult.kind, 'applied');
  assert.deepEqual(Buffer.from(chain.b.epochKey), Buffer.from(chain.a.epochKey));
  assert.equal(chain.c.epochKey, null);
  assert.equal(chain.b.roster.epoch, 1);
  assert.deepEqual(
    plain(chain.bResult.events.map((e) => [e.kind, e.device.id]).sort()),
    [a.card.id, devices[1].card.id].sort().map((id) => ['approved', id])
  );

  const bundle = v5.buildBundleV5(emptyVault());
  const snapshot = await publish(chain.a, 'update', { bundle });
  assert.equal(JSON.parse(snapshot.content).e, 1);
  assert.equal(reasonOf(await v5.readEventV5(chain.b, snapshot)), 'message');
  assert.equal(reasonOf(await v5.readEventV5(chain.c, snapshot)), 'epoch');

  // C holds the seed but cannot publish the vault.
  await assert.rejects(publish(chain.c, 'update', { bundle }));

  // Nor can it slip a chain-key snapshot past approved devices.
  const openC = { ...chain.c, roster: chainState(c).roster };
  const sneaky = await publish(openC, 'update', { bundle });
  assert.equal(reasonOf(await v5.readEventV5(chain.b, sneaky)), 'unapproved');

  // Non-snapshot traffic still flows under the chain key.
  const heartbeat = await publish(chain.c, 'heartbeat', { digest: 'd' });
  assert.equal(reasonOf(await v5.readEventV5(chain.a, heartbeat)), 'message');
});

test('AAD binds the epoch: the same key under another epoch does not open', async () => {
  const chain = await approvalChain();
  const snapshot = await publish(chain.a, 'update', { bundle: v5.buildBundleV5(emptyVault()) });
  const envelope = JSON.parse(snapshot.content);

  // B holds the epoch 1 key, but is told it belongs to epoch 2.
  const later = { ...chain.b, roster: { ...chain.b.roster, epoch: 2 } };
  const relabelled = JSON.stringify({ ...envelope, e: 2 });
  assert.equal(reasonOf(await v5.readEventV5(later, snapshot, relabelled)), 'decrypt');
  assert.equal(reasonOf(await v5.readEventV5(chain.b, snapshot)), 'message');
});

test('a new enrolment waits as pending in approval mode', async () => {
  const chain = await approvalChain();
  const newcomer = v5.loadDevice(v5.createDeviceSecrets());
  const { event } = v5.applyEnrolment(chain.a.roster, newcomer.card);
  assert.equal(event.kind, 'pending');
});

test('evicting a device rotates the epoch key to the remaining devices', async () => {
  const [a, b, c] = devices;
  const chain = await approvalChain();

  // Approve C, then evict B.
  const approveC = await v5.rotateEpoch(chain.a, [a.card.id, b.card.id, c.card.id], NOW + 1);
  const a2 = { ...chain.a, roster: approveC.roster, epochKey: approveC.epochKey };
  const evictB = await v5.rotateEpoch(a2, [a.card.id, c.card.id], NOW + 2);
  const a3 = { ...a2, roster: evictB.roster, epochKey: evictB.epochKey };

  const bResult = await v5.applyRosterUpdate(chain.b, plain(evictB.update));
  const cResult = await v5.applyRosterUpdate(chain.c, plain(evictB.update));
  assert.equal(bResult.kind, 'applied');
  assert.equal(bResult.roster.epoch, 3);
  assert.equal(bResult.epochKey, null);
  assert.ok(bResult.events.some((e) => e.kind === 'evicted' && e.device.id === b.card.id));
  assert.deepEqual(Buffer.from(cResult.epochKey), Buffer.from(evictB.epochKey));
  assert.notDeepEqual(Buffer.from(evictB.epochKey), Buffer.from(chain.a.epochKey));

  const b3 = { ...chain.b, roster: bResult.roster, epochKey: bResult.epochKey };
  const c3 = { ...chain.c, roster: cResult.roster, epochKey: cResult.epochKey };
  const snapshot = await publish(a3, 'update', { bundle: v5.buildBundleV5(emptyVault()) });
  assert.equal(reasonOf(await v5.readEventV5(c3, snapshot)), 'message');
  assert.equal(reasonOf(await v5.readEventV5(b3, snapshot)), 'epoch');

  // B, still holding the old epoch key, cannot publish to the new epoch.
  const stale = { ...b3, roster: chain.b.roster, epochKey: chain.b.epochKey };
  const old = await publish(stale, 'update', { bundle: v5.buildBundleV5(emptyVault()) });
  assert.equal(reasonOf(await v5.readEventV5(c3, old)), 'epoch');

  // B can no longer change the roster.
  await assert.rejects(v5.rotateEpoch(b3, [b.card.id], NOW + 3));
});

test('a device far behind verifies the whole roster history', async () => {
  const [a, b, c] = devices;
  const chain = await approvalChain();
  const step = await v5.rotateEpoch(chain.a, [a.card.id, c.card.id], NOW + 1);
  const a2 = { ...chain.a, roster: step.roster, epochKey: step.epochKey };
  const last = await v5.rotateEpoch(a2, [a.card.id, b.card.id, c.card.id], NOW + 2);

  // A fresh device that knows no enrolment yet still reaches epoch 3.
  const fresh = { ...chainState(c, []) };
  const result = await v5.applyRosterUpdate(fresh, plain(last.update));
  assert.equal(result.kind, 'applied');
  assert.equal(result.roster.epoch, 3);
  assert.equal(result.roster.history.length, 3);
  assert.deepEqual(Buffer.from(result.epochKey), Buffer.from(last.epochKey));

  // Replaying the same update changes nothing.
  const again = await v5.applyRosterUpdate({ ...fresh, roster: result.roster }, plain(last.update));
  assert.equal(again.roster, result.roster);
});

test('rejects roster changes that are forged, forked or unlinked', async () => {
  const [a, b, c] = devices;
  const chain = await approvalChain();

  // C is enrolled but not approved: its change is refused.
  const cRogue = await v5.rotateEpoch(
    { ...chain.c, roster: { ...chain.c.roster, approved: [c.card.id] } },
    [c.card.id],
    NOW
  );
  assert.equal(reasonOf(await v5.applyRosterUpdate(chain.b, plain(cRogue.update))), 'unapproved');

  // A legitimate change with its content altered.
  const step = await v5.rotateEpoch(chain.a, [a.card.id, b.card.id, c.card.id], NOW + 1);
  const altered = plain(step.update);
  altered.history[1].at += 1;
  assert.equal(reasonOf(await v5.applyRosterUpdate(chain.b, altered)), 'signature');

  // Wraps swapped for another epoch's.
  const swapped = { ...plain(step.update), wraps: plain(chain.update.wraps) };
  assert.equal(reasonOf(await v5.applyRosterUpdate(chain.b, swapped)), 'binding');

  // A competing epoch 1 from a device this chain never approved is a fork, refused.
  const fork = await v5.rotateEpoch(chainState(c), [a.card.id, c.card.id], NOW);
  assert.equal(reasonOf(await v5.applyRosterUpdate(chain.a, plain(fork.update))), 'conflict');
  const takeover = await v5.rotateEpoch(chainState(c), [c.card.id], NOW);
  assert.equal(reasonOf(await v5.applyRosterUpdate(chain.a, plain(takeover.update))), 'conflict');

  // A gap in the history.
  const gap = { history: [step.update.history[1]], wraps: step.update.wraps };
  assert.equal(reasonOf(await v5.applyRosterUpdate(chainState(b), plain(gap))), 'epoch');
});

/** Four enrolled devices, A, B and X approved at epoch 1. */
async function chainWithX() {
  const [a, b, c] = devices;
  const x = v5.loadDevice(v5.createDeviceSecrets(), 'X', 'test');
  const members = [a, b, c, x];
  const enabled = await v5.rotateEpoch(
    chainState(a, members),
    [a.card.id, b.card.id, x.card.id],
    NOW
  );
  const join = async (self) => {
    const result = await v5.applyRosterUpdate(chainState(self, members), plain(enabled.update));
    return { ...chainState(self, members), roster: result.roster, epochKey: result.epochKey };
  };
  return { x, members, a: await join(a), b: await join(b), c: await join(c), xs: await join(x) };
}

function adopt(state, result) {
  assert.equal(result.kind, 'applied');
  return { ...state, roster: result.roster, epochKey: result.epochKey };
}

test('concurrent roster changes converge on one branch', async () => {
  const [a, b, c] = devices;
  const chain = await chainWithX();
  const x = chain.x;

  // From the same head, A approves C while B evicts X.
  const approveC = await v5.rotateEpoch(
    chain.a,
    [a.card.id, b.card.id, x.card.id, c.card.id],
    NOW + 1
  );
  const evictX = await v5.rotateEpoch(chain.b, [a.card.id, b.card.id], NOW + 1);
  const aFork = { ...chain.a, roster: approveC.roster, epochKey: approveC.epochKey };
  const bFork = { ...chain.b, roster: evictX.roster, epochKey: evictX.epochKey };

  // The eviction wins on both sides, whichever arrives first.
  const onA = await v5.applyRosterUpdate(aFork, plain(evictX.update));
  const onB = await v5.applyRosterUpdate(bFork, plain(approveC.update));
  assert.equal(onA.kind, 'applied');
  assert.equal(reasonOf(onB), 'conflict');
  assert.equal(onA.roster.head, bFork.roster.head);
  assert.deepEqual(plain(onA.roster.approved), plain(bFork.roster.approved));
  assert.equal(onA.roster.history.length, 2);
  assert.deepEqual(Buffer.from(onA.epochKey), Buffer.from(evictX.epochKey));

  // A learns that its approval of C and X's approval were undone.
  const undone = onA.events.map((e) => [e.kind, e.device.id]).sort();
  assert.deepEqual(
    plain(undone),
    [
      ['evicted', c.card.id],
      ['evicted', x.card.id],
    ].sort()
  );

  // Edits flow between A and B again; X reads nothing, in either arrival order.
  const a2 = adopt(aFork, onA);
  const snapshot = await publish(a2, 'update', { bundle: v5.buildBundleV5(emptyVault()) });
  assert.equal(reasonOf(await v5.readEventV5(bFork, snapshot)), 'message');

  const xFirst = adopt(chain.xs, await v5.applyRosterUpdate(chain.xs, plain(approveC.update)));
  assert.ok(xFirst.epochKey);
  const xAfter = adopt(xFirst, await v5.applyRosterUpdate(xFirst, plain(evictX.update)));
  assert.equal(xAfter.epochKey, null);
  assert.equal(xAfter.roster.head, bFork.roster.head);
  assert.equal(reasonOf(await v5.readEventV5(xAfter, snapshot)), 'epoch');

  // A can approve C again on top of the winning branch.
  const again = await v5.rotateEpoch(a2, [a.card.id, b.card.id, c.card.id], NOW + 2);
  assert.equal((await v5.applyRosterUpdate(bFork, plain(again.update))).kind, 'applied');
});

test('an evicted device cannot rewrite the roster history', async () => {
  const [a, b, c] = devices;
  const chain = await chainWithX();
  const x = chain.x;

  // A evicts X, then approves C.
  const evict = await v5.rotateEpoch(chain.a, [a.card.id, b.card.id], NOW + 1);
  const a2 = { ...chain.a, roster: evict.roster, epochKey: evict.epochKey };
  const approve = await v5.rotateEpoch(a2, [a.card.id, b.card.id, c.card.id], NOW + 2);
  const b3 = adopt(chain.b, await v5.applyRosterUpdate(chain.b, plain(approve.update)));

  // X, still on epoch 1 where it was approved, forks epoch 2: keeping everyone,
  // or keeping only itself. Neither replaces the branch that evicted it.
  const keepAll = await v5.rotateEpoch(
    chain.xs,
    [a.card.id, b.card.id, c.card.id, x.card.id],
    NOW + 3
  );
  const onlyX = await v5.rotateEpoch(chain.xs, [x.card.id], NOW + 3);
  for (const fork of [keepAll, onlyX]) {
    const result = await v5.applyRosterUpdate(b3, plain(fork.update));
    assert.equal(reasonOf(result), 'conflict');
  }
  assert.equal(b3.roster.head, approve.roster.head);
});

test('snapshots wait until the roster is settled', async () => {
  const [a, b, c] = devices;
  const chain = await approvalChain();

  // C is not approved; it seals an open-mode snapshot under the chain key.
  const openC = { ...chain.c, roster: chainState(c).roster };
  const sneaky = await publish(openC, 'update', { bundle: v5.buildBundleV5(emptyVault()) });

  // A new device that has not yet read the relays' roster holds it back.
  const fresh = v5.loadDevice(v5.createDeviceSecrets(), 'D', 'test');
  const unsettled = chainState(fresh, [a, b, c, fresh], { settled: false });
  assert.equal(reasonOf(await v5.readEventV5(unsettled, sneaky)), 'unsettled');

  // Non-snapshot traffic is not held back.
  const heartbeat = await publish(chain.c, 'heartbeat', { digest: 'd' });
  assert.equal(reasonOf(await v5.readEventV5(unsettled, heartbeat)), 'message');

  // Having read the roster, it refuses the snapshot.
  const result = await v5.applyRosterUpdate(unsettled, plain(chain.update));
  const settled = { ...adopt(unsettled, result), settled: true };
  assert.equal(reasonOf(await v5.readEventV5(settled, sneaky)), 'unapproved');

  // On a chain that really is open, the same snapshot reads once settled.
  const open = chainState(fresh, [a, b, c, fresh]);
  assert.equal(reasonOf(await v5.readEventV5(open, sneaky)), 'message');
});

test('only snapshot messages may carry a bundle', async () => {
  const chain = await approvalChain();
  const bundle = v5.buildBundleV5(emptyVault());

  // C is not approved; a bundle on any other message type is refused.
  for (const type of ['heartbeat', 'announce', 'request', 'enrol', 'roster']) {
    const payload = type === 'enrol' ? { card: devices[2].card, bundle } : { bundle };
    const event = await publish(chain.c, type, payload);
    assert.equal(reasonOf(await v5.readEventV5(chain.a, event)), 'malformed', type);
  }

  // Also in open mode, from a trusted seed holder.
  const open = await publish(chainState(devices[0]), 'heartbeat', { bundle });
  assert.equal(reasonOf(await v5.readEventV5(chainState(devices[1]), open)), 'malformed');
});

// ── Bundles and convergence state ───────────────────────────────────────

test('v5 bundles carry folders, membership and per-record algorithms', () => {
  const vault = {
    passkeys: [{ id: 'p1' }, { id: 'p2', algorithm: -8 }],
    totpEntries: [{ id: 't1' }],
    deletions: [{ kind: 'totp', id: 't0', deletedAt: 1 }],
    folders: {
      folders: [{ id: 'f', name: 'Work', parentId: null, createdAt: 1, updatedAt: 1 }],
      memberships: [{ recordKind: 'passkey', recordId: 'p1', folderId: 'f', updatedAt: 1 }],
    },
  };
  const bundle = plain(v5.buildBundleV5(vault));
  assert.equal(bundle.version, '5.0');
  assert.deepEqual(bundle.algorithms, { p1: -7, p2: -8 });
  // Records are not rewritten: the algorithm map travels beside them.
  assert.deepEqual(bundle.passkeys, vault.passkeys);

  const read = plain(v5.readBundleV5(bundle));
  assert.deepEqual(read.folders, vault.folders);
  assert.deepEqual(read.totpEntries, vault.totpEntries);

  for (const version of ['4.0', '6.0', undefined]) {
    assert.throws(() => v5.readBundleV5({ ...bundle, version }), /Unsupported sync bundle version/);
  }
});

test('heartbeat digests give each peer an in-sync or diverged state', () => {
  const mine = v5.vaultDigest(emptyVault());
  const states = plain(v5.peerSyncStates(mine, { b: mine, c: 'other' }));
  assert.deepEqual(states, { b: 'in-sync', c: 'diverged' });
});
