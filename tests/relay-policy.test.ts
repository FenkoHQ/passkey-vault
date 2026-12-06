import { spawnSync } from 'child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import * as secp256k1 from '@noble/secp256k1';
import { bytesToHex } from '@noble/hashes/utils';
import { signNostrEvent, signSyncEvent, type NostrEvent } from '../src/sync/sync-core';
import { eventAddressV5 } from '../src/sync/sync-v5';

// The self-hosted relay guide's write-policy plugin, fed events signed the way the apps sign them.
const PLUGIN = 'docs/relay/policy/allowlist.py';

interface Decision {
  id: string;
  action: string;
  msg?: string;
}

function keys() {
  const nostrPrivateKey = secp256k1.utils.randomSecretKey();
  const nostrPublicKey = bytesToHex(secp256k1.schnorr.getPublicKey(nostrPrivateKey));
  return { nostrPrivateKey, nostrPublicKey };
}

function request(event: NostrEvent) {
  return { type: 'new', event, receivedAt: 0, sourceType: 'IP4', sourceInfo: '203.0.113.5' };
}

let dir: string;

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'relay-policy-'));
});

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

// Run the plugin on these events with this allowlist file content.
function run(events: NostrEvent[], allowlist: string | null) {
  const path = join(dir, `allowlist-${Math.random()}.txt`);
  if (allowlist !== null) {
    writeFileSync(path, allowlist);
  }

  const input = events.map((event) => JSON.stringify(request(event))).join('\n') + '\n';
  const result = spawnSync('python3', ['-I', PLUGIN], {
    input,
    encoding: 'utf8',
    env: { PATH: process.env.PATH, ALLOWLIST: path },
  });
  expect(result.status).toBe(0);

  const decisions = result.stdout
    .trim()
    .split('\n')
    .map((line) => JSON.parse(line) as Decision);
  const logs = result.stderr
    .trim()
    .split('\n')
    .map((line) => JSON.parse(line));
  return { decisions, logs };
}

test('accepts v5 and v4 sync events from listed keys only', async () => {
  const device = keys();
  const chain = keys();
  const stranger = keys();
  const address = eventAddressV5('0123456789abcdef0123456789abcdef', 'update');
  const tags = [
    ['d', `${address}-0`],
    ['h', '0123456789abcdef0123456789abcdef'],
  ];

  const v5 = await signNostrEvent(device, tags, 'sealed');
  const v4 = await signSyncEvent(chain, 'chain-id', 'device-id', 'sealed', 'update');
  const v4Live = await signSyncEvent(chain, 'chain-id', 'device-id', 'sealed', 'announce');
  const unlisted = await signNostrEvent(stranger, tags, 'sealed');

  const allowlist = `# relay keys\n${device.nostrPublicKey}  laptop\n${chain.nostrPublicKey} chain\n`;
  const { decisions, logs } = run([v5, v4, v4Live, unlisted], allowlist);

  expect(decisions.map((d) => [d.id, d.action])).toEqual([
    [v5.id, 'accept'],
    [v4.id, 'accept'],
    [v4Live.id, 'accept'],
    [unlisted.id, 'reject'],
  ]);
  expect(decisions[3].msg).toMatch(/^blocked: /);

  const writes = logs.filter((line) => line.event === 'write');
  expect(writes.map((line) => line.proto)).toEqual(['v5', 'v4', 'v4', 'v5']);
  expect(writes[3]).toMatchObject({
    action: 'reject',
    reason: 'pubkey',
    pubkey: stranger.nostrPublicKey,
    ip: '203.0.113.5',
  });
});

test('rejects other kinds and other applications', async () => {
  const device = keys();
  const note = { ...(await signNostrEvent(device, [], 'hello')), kind: 1 };
  const other = await signNostrEvent(device, [['d', 'another-app']], 'data');

  const { decisions } = run([note, other], `${device.nostrPublicKey}\n`);

  expect(decisions.map((d) => d.action)).toEqual(['reject', 'reject']);
});

test('allows nobody while the allowlist file is missing', async () => {
  const device = keys();
  const event = await signSyncEvent(device, 'chain-id', 'device-id', 'sealed', 'update');

  const { decisions, logs } = run([event], null);

  expect(decisions[0].action).toBe('reject');
  expect(logs[0].event).toBe('allowlist-missing');
});
