/**
 * Local sync monitoring: journal capping and redaction, relay health
 * counters, and when alerts fire.
 */

import {
  AlertKind,
  DIVERGENCE_ALERT_MS,
  JournalKind,
  MAX_JOURNAL_ENTRIES,
  RelayState,
  SyncMonitor,
  WRITE_ALERT_MS,
  journalExport,
  snapshotCounts,
  type MonitorRecord,
  type SyncNote,
} from '../../src/sync/sync-monitor';
import { countConflicts } from '../../src/sync/merge';

const CHAIN = 'ab'.repeat(16);
const PEER = 'c0ffee00'.repeat(4);
const OTHER = 'deadbeef'.repeat(4);
const RELAY = 'wss://relay.example/path?token=secret';
const MINUTE = 60 * 1000;

function monitor(raw: unknown = null): { m: SyncMonitor; saved: MonitorRecord[] } {
  const saved: MonitorRecord[] = [];
  const m = SyncMonitor.load(raw, CHAIN, { save: (record) => void saved.push(record) });
  return { m, saved };
}

/** A monitor past its first settle, so joins raise alerts. */
function settled(raw: unknown = null): ReturnType<typeof monitor> {
  const made = monitor(raw);
  made.m.note({ kind: 'settled' });
  return made;
}

describe('journal', () => {
  test('keeps the newest entries up to the cap', async () => {
    const { m, saved } = monitor();
    const total = MAX_JOURNAL_ENTRIES + 25;
    for (let i = 0; i < total; i++) {
      m.note({ kind: 'epoch', epoch: i }, 1000 + i);
    }
    const { journal } = m.report(5000);
    expect(journal).toHaveLength(MAX_JOURNAL_ENTRIES);
    expect(journal[0].epoch).toBe(total - MAX_JOURNAL_ENTRIES);
    expect(journal[journal.length - 1].epoch).toBe(total - 1);

    await m.flush();
    expect(saved[saved.length - 1].journal).toHaveLength(MAX_JOURNAL_ENTRIES);
  });

  test('a stored journal over the cap, or for another chain, is trimmed or dropped', () => {
    const entries = Array.from({ length: MAX_JOURNAL_ENTRIES + 10 }, (_, i) => ({
      at: i,
      kind: JournalKind.EpochRotated,
      epoch: i,
    }));
    const record = {
      schema: 1,
      chainId: CHAIN,
      journal: entries,
      seen: {},
      diverged: {},
      joins: [],
    };
    expect(monitor(record).m.report().journal).toHaveLength(MAX_JOURNAL_ENTRIES);
    expect(monitor({ ...record, chainId: 'other' }).m.report().journal).toHaveLength(0);
    expect(monitor({ ...record, schema: 99 }).m.report().journal).toHaveLength(0);
  });

  test('folds a relay refusing the same thing again into one entry', () => {
    const { m } = monitor();
    for (let i = 0; i < 3; i++) {
      m.relayAck(RELAY, `e${i}`, false, 'rate-limited: slow down', 1000 + i);
    }
    m.relayAck(RELAY, 'e9', false, 'blocked: not on the list', 2000);
    const journal = m.report().journal;
    expect(journal).toHaveLength(2);
    expect(journal[0]).toMatchObject({ reason: 'rate-limited', repeat: 3, at: 1002 });
    expect(journal[1]).toMatchObject({ reason: 'blocked', at: 2000 });
  });

  test('records snapshots, merges, conflicts and devices with counts', () => {
    const { m } = settled();
    const counts = { passkeys: 3, totp: 2, deletions: 1, folders: 4 };
    m.published(counts, 10);
    m.note({ kind: 'merged', device: PEER, counts, conflicts: 2 }, 20);
    m.note({ kind: 'merged', device: PEER, counts, conflicts: 0 }, 30);
    m.note({ kind: 'device', change: 'joined', device: PEER }, 40);
    m.note({ kind: 'device', change: 'evicted', device: PEER }, 50);
    m.note({ kind: 'device', change: 'approved', device: PEER }, 60);

    expect(m.report().journal.map((entry) => entry.kind)).toEqual([
      JournalKind.SnapshotPublished,
      JournalKind.SnapshotMerged,
      JournalKind.ConflictsResolved,
      JournalKind.SnapshotMerged,
      JournalKind.DeviceJoined,
      JournalKind.DeviceEvicted,
    ]);
    expect(m.report().journal[0]).toMatchObject({ passkeys: 3, totp: 2, deletions: 1, folders: 4 });
    expect(m.report().journal[2]).toMatchObject({ device: PEER.slice(0, 8), conflicts: 2 });
  });

  test('the export is the journal and nothing else', () => {
    const { m } = settled();
    m.published({ passkeys: 1, totp: 0, deletions: 0, folders: 0 }, 10);
    const file = JSON.parse(journalExport(m.report().journal, 99));
    expect(file).toEqual({
      kind: 'fenko-vault-sync-journal',
      exportedAt: 99,
      entries: [
        {
          at: 10,
          kind: JournalKind.SnapshotPublished,
          passkeys: 1,
          totp: 0,
          deletions: 0,
          folders: 0,
        },
      ],
    });
  });
});

describe('redaction', () => {
  const SECRETS = [
    'secret-bank.example',
    'alice@example.com',
    'PRIVATE-KEY',
    'token=secret',
    '/path',
    'f'.repeat(64),
    'e'.repeat(64),
  ];

  function assertClean(value: unknown): void {
    const text = JSON.stringify(value);
    for (const secret of SECRETS) {
      expect(text).not.toContain(secret);
    }
  }

  test('no note, ack or stored record gets a secret, rpId or account into an entry', async () => {
    const { m, saved } = settled();
    const sneaky = {
      rpId: 'secret-bank.example',
      account: 'alice@example.com',
      privateKey: 'PRIVATE-KEY-1',
    };
    // Extra fields on a note are ignored, wherever they hide.
    m.note(
      {
        kind: 'merged',
        device: PEER,
        counts: { ...snapshotCounts({ passkeys: [sneaky], totpEntries: [] }), ...sneaky },
        conflicts: 1,
        ...sneaky,
      } as unknown as SyncNote,
      10
    );
    m.note({ kind: 'device', change: 'joined', device: 'alice@example.com' }, 20);
    m.note(
      { kind: 'device', change: 'joined', device: PEER, ...sneaky } as unknown as SyncNote,
      25
    );
    m.note({ kind: 'digests', local: 'f'.repeat(64), heard: { [PEER]: 'e'.repeat(64) } }, 30);
    m.relayAck(RELAY, 'e1', false, 'invalid: secret-bank.example alice@example.com', 40);
    m.relayAck('wss://alice@example.com/', 'e2', false, 'whatever PRIVATE-KEY', 50);

    const { journal } = m.report(60);
    assertClean(journal);
    await m.flush();
    expect(saved.length).toBeGreaterThan(0);
    for (const record of saved) {
      assertClean(record);
    }

    // Rejections keep only the NIP-01 code; unknown text reads as "other".
    const reasons = journal
      .filter((e) => e.kind === JournalKind.RelayRejected)
      .map((e) => e.reason);
    expect(reasons).toEqual(['invalid', 'other']);
    expect(journal.find((e) => e.kind === JournalKind.RelayRejected)?.relay).toBe('relay.example');
    for (const entry of journal) {
      expect(Object.keys(entry).every((key) => !(key in sneaky))).toBe(true);
    }
  });

  test('a tampered stored journal is cleaned on load', () => {
    const record = {
      schema: 1,
      chainId: CHAIN,
      journal: [
        { at: 1, kind: JournalKind.SnapshotMerged, device: PEER, rpId: 'secret-bank.example' },
        { at: 2, kind: 'made-up', note: 'alice@example.com' },
        {
          at: 3,
          kind: JournalKind.RelayRejected,
          relay: 'wss://relay.example/path',
          reason: 'PRIVATE-KEY',
        },
        'PRIVATE-KEY',
      ],
      seen: {},
      diverged: {},
      joins: [],
    };
    const { journal } = monitor(record).m.report();
    assertClean(journal);
    expect(journal).toEqual([
      { at: 1, kind: JournalKind.SnapshotMerged, device: PEER.slice(0, 8) },
      { at: 3, kind: JournalKind.RelayRejected, relay: 'relay.example', reason: 'other' },
    ]);
  });
});

describe('relay health', () => {
  test('counts sends, acks and rejections, and times round trips', () => {
    const { m } = monitor();
    m.relayState(RELAY, RelayState.Open);
    m.relaySent(RELAY, 'a', 1000);
    m.relaySent(RELAY, 'b', 1000);
    m.relaySent(RELAY, 'c', 1000);
    m.relayAck(RELAY, 'a', true, '', 1100);
    m.relayAck(RELAY, 'b', true, 'duplicate: have it', 1200);
    m.relayAck(RELAY, 'c', false, 'blocked: pubkey not allowed', 1300);

    const [relay] = m.report(1400).relays;
    expect(relay).toMatchObject({
      url: RELAY,
      state: RelayState.Open,
      sent: 3,
      accepted: 2,
      rejected: 1,
      lastAcceptedAt: 1200,
      lastRejection: { at: 1300, reason: 'blocked: pubkey not allowed' },
    });
    expect(relay.ackRate).toBeCloseTo(2 / 3);
    // Smoothed: 100, then 100 + 0.3 * (200 - 100), then 130 + 0.3 * (300 - 130).
    expect(relay.rttMs).toBe(181);
  });

  test('tracks each relay apart, and an unsent relay has no rate', () => {
    const { m } = monitor();
    m.relayState('wss://one', RelayState.Open);
    m.relayState('wss://two', RelayState.Connecting);
    m.relaySent('wss://one', 'a', 0);
    m.relayAck('wss://one', 'a', true, '', 50);
    m.relayState('wss://one', RelayState.Closed);

    const relays = m.report(100).relays;
    expect(relays.map((r) => [r.url, r.state, r.ackRate])).toEqual([
      ['wss://one', RelayState.Closed, 1],
      ['wss://two', RelayState.Connecting, null],
    ]);
  });

  test('alerts when no relay accepts a write for the threshold, and clears on an accept', () => {
    const { m } = monitor();
    m.relaySent('wss://one', 'a', 0);
    m.relaySent('wss://two', 'a', 0);
    m.relayAck('wss://one', 'a', false, 'blocked: no', 10);
    m.relayAck('wss://two', 'a', false, 'restricted: no', 10);
    const noWrites = (now: number) =>
      m.report(now).alerts.filter((alert) => alert.kind === AlertKind.NoWrites);

    expect(noWrites(WRITE_ALERT_MS - 1)).toHaveLength(0);
    expect(noWrites(WRITE_ALERT_MS)).toEqual([{ kind: AlertKind.NoWrites, since: 0 }]);

    m.relaySent('wss://one', 'b', WRITE_ALERT_MS + 1);
    m.relayAck('wss://one', 'b', true, '', WRITE_ALERT_MS + 2);
    expect(noWrites(WRITE_ALERT_MS * 3)).toHaveLength(0);
  });

  test('alerts when no relay is open for the threshold, and clears when one opens', () => {
    const { m } = monitor();
    const noWrites = (now: number) =>
      m.report(now).alerts.filter((alert) => alert.kind === AlertKind.NoWrites);
    // No relay tried yet: sync has not started.
    expect(noWrites(WRITE_ALERT_MS * 10)).toHaveLength(0);

    m.relayState('wss://one', RelayState.Connecting, 0);
    m.relayState('wss://two', RelayState.Connecting, 0);
    m.relayState('wss://one', RelayState.Closed, 10);
    m.relayState('wss://two', RelayState.Closed, 10);
    expect(noWrites(WRITE_ALERT_MS - 1)).toHaveLength(0);
    expect(noWrites(10 * 60 * 60 * 1000)).toEqual([{ kind: AlertKind.NoWrites, since: 0 }]);

    m.relayState('wss://two', RelayState.Open, 10 * 60 * 60 * 1000);
    expect(noWrites(10 * 60 * 60 * 1000 + 1)).toHaveLength(0);
  });

  test('one relay dropping while another stays open raises nothing', () => {
    const { m } = monitor();
    m.relayState('wss://one', RelayState.Open, 0);
    m.relayState('wss://two', RelayState.Open, 0);
    m.relayState('wss://one', RelayState.Closed, 10);
    expect(m.report(WRITE_ALERT_MS * 10).alerts).toHaveLength(0);

    m.relayState('wss://two', RelayState.Closed, WRITE_ALERT_MS * 10);
    expect(m.report(WRITE_ALERT_MS * 11).alerts).toEqual([
      { kind: AlertKind.NoWrites, since: WRITE_ALERT_MS * 10 },
    ]);
  });
});

describe('alerts', () => {
  test('a new device raises an alert until dismissed; devices read while settling do not', async () => {
    const fresh = monitor();
    fresh.m.note({ kind: 'device', change: 'joined', device: OTHER }, 1);
    fresh.m.note({ kind: 'settled' });
    fresh.m.note({ kind: 'device', change: 'pending', device: PEER }, 2);
    expect(fresh.m.report().alerts).toEqual([
      { kind: AlertKind.DeviceJoined, device: PEER, since: 2 },
    ]);
    // Both joins are in the journal.
    expect(
      fresh.m.report().journal.filter((e) => e.kind === JournalKind.DeviceJoined)
    ).toHaveLength(2);

    fresh.m.dismiss();
    expect(fresh.m.report().alerts).toHaveLength(0);

    // A monitor reopened from storage alerts at once: its devices are known.
    await fresh.m.flush();
    const reopened = monitor(fresh.saved[fresh.saved.length - 1]);
    reopened.m.note({ kind: 'device', change: 'joined', device: OTHER }, 3);
    expect(reopened.m.report().alerts.map((alert) => alert.device)).toEqual([OTHER]);
  });

  test('an evicted device clears its alerts', () => {
    const { m } = settled();
    m.note({ kind: 'device', change: 'joined', device: PEER }, 1);
    m.note({ kind: 'device', change: 'evicted', device: PEER }, 2);
    expect(m.report().alerts).toHaveLength(0);
  });

  describe('divergence', () => {
    const LOCAL = 'a'.repeat(64);
    const THEIRS = 'b'.repeat(64);
    const differs: SyncNote = { kind: 'digests', local: LOCAL, heard: { [PEER]: THEIRS } };
    const matches: SyncNote = { kind: 'digests', local: LOCAL, heard: { [PEER]: LOCAL } };
    const seen = (at: number): SyncNote => ({ kind: 'seen', device: PEER, version: '5.0', at });
    // The peer publishes every heartbeat from `from` to `to`.
    const BEAT = 5 * 60 * 1000;
    const online = (m: SyncMonitor, from: number, to: number) => {
      for (let at = from; at <= to; at += BEAT) {
        m.note(seen(at), at);
      }
    };
    const divergence = (m: SyncMonitor, now: number) =>
      m.report(now).alerts.filter((alert) => alert.kind === AlertKind.Divergence);

    test('fires once a peer still active differs for the threshold', () => {
      const { m } = settled();
      m.note(seen(0), 0);
      m.note(differs, 0);
      online(m, BEAT, DIVERGENCE_ALERT_MS - BEAT);
      m.note(seen(DIVERGENCE_ALERT_MS - 1), DIVERGENCE_ALERT_MS - 1);
      expect(divergence(m, DIVERGENCE_ALERT_MS - 1)).toHaveLength(0);

      m.note(seen(DIVERGENCE_ALERT_MS), DIVERGENCE_ALERT_MS);
      expect(divergence(m, DIVERGENCE_ALERT_MS)).toEqual([
        { kind: AlertKind.Divergence, device: PEER, since: 0 },
      ]);
      const detected = m.report().journal.filter((e) => e.kind === JournalKind.DivergenceDetected);
      expect(detected).toHaveLength(1);

      // Reported once, however long it lasts.
      m.note(seen(DIVERGENCE_ALERT_MS * 4), DIVERGENCE_ALERT_MS * 4);
      m.note(differs, DIVERGENCE_ALERT_MS * 4);
      expect(
        m.report().journal.filter((e) => e.kind === JournalKind.DivergenceDetected)
      ).toHaveLength(1);
    });

    test('an offline peer that differs is behind, not diverged', () => {
      const { m } = settled();
      m.note(seen(0), 0);
      m.note(differs, 0);
      expect(divergence(m, DIVERGENCE_ALERT_MS * 10)).toHaveLength(0);
    });

    test('a peer coming back online gets the full threshold to catch up', () => {
      const HOUR = 60 * 60 * 1000;
      const { m } = settled();
      m.note(seen(0), 0);
      m.note(differs, 5 * 60 * 1000);
      // Back ten hours later, before it has merged anything.
      m.note(seen(10 * HOUR), 10 * HOUR);
      expect(divergence(m, 10 * HOUR)).toHaveLength(0);
      expect(m.report().journal).toHaveLength(0);

      // Still different after a full threshold online.
      online(m, 10 * HOUR, 10 * HOUR + DIVERGENCE_ALERT_MS);
      expect(divergence(m, 10 * HOUR + DIVERGENCE_ALERT_MS)).toEqual([
        { kind: AlertKind.Divergence, device: PEER, since: 10 * HOUR },
      ]);
    });

    test('a peer never seen before starts its clock when first heard', () => {
      const { m } = settled();
      m.note(differs, 0);
      m.note(seen(DIVERGENCE_ALERT_MS * 4), DIVERGENCE_ALERT_MS * 4);
      expect(divergence(m, DIVERGENCE_ALERT_MS * 4)).toHaveLength(0);
    });

    test('a peer that catches up before the threshold never alerts', () => {
      const { m } = settled();
      m.note(differs, 0);
      m.note(matches, DIVERGENCE_ALERT_MS - 1);
      m.note(seen(DIVERGENCE_ALERT_MS * 2), DIVERGENCE_ALERT_MS * 2);
      m.note(differs, DIVERGENCE_ALERT_MS * 2);
      expect(divergence(m, DIVERGENCE_ALERT_MS * 2)).toHaveLength(0);
      expect(m.report().journal).toHaveLength(0);
    });

    test('matching again clears the alert and journals it', () => {
      const { m } = settled();
      m.note(seen(0), 0);
      m.note(differs, 0);
      online(m, BEAT, DIVERGENCE_ALERT_MS);
      expect(divergence(m, DIVERGENCE_ALERT_MS)).toHaveLength(1);

      m.note(matches, DIVERGENCE_ALERT_MS + 1);
      expect(divergence(m, DIVERGENCE_ALERT_MS + 1)).toHaveLength(0);
      expect(m.report().journal.map((e) => e.kind)).toEqual([
        JournalKind.DivergenceDetected,
        JournalKind.DivergenceCleared,
      ]);
    });

    test('the timing survives a restart', async () => {
      const first = settled();
      first.m.note(seen(0), 0);
      first.m.note(differs, 0);
      await first.m.flush();
      const second = settled(first.saved[first.saved.length - 1]);
      online(second.m, BEAT, DIVERGENCE_ALERT_MS);
      expect(divergence(second.m, DIVERGENCE_ALERT_MS)).toHaveLength(1);
    });

    test('a peer no longer reported drops out', () => {
      const { m } = settled();
      m.note(differs, 0);
      m.note({ kind: 'digests', local: LOCAL, heard: {} }, 1);
      m.note(seen(DIVERGENCE_ALERT_MS), DIVERGENCE_ALERT_MS);
      expect(divergence(m, DIVERGENCE_ALERT_MS)).toHaveLength(0);
    });
  });
});

describe('peers seen', () => {
  test('keeps the latest time and version, never one in the future', () => {
    const { m } = monitor();
    m.note({ kind: 'seen', device: PEER, version: '5.0', at: 500 }, 1000);
    m.note({ kind: 'seen', device: PEER, version: '5.0', at: 300 }, 1000);
    expect(m.report().peers[PEER]).toEqual({ at: 500, v: '5.0' });
    m.note({ kind: 'seen', device: PEER, version: '5.0', at: 9999 }, 2000);
    expect(m.report().peers[PEER]).toEqual({ at: 2000, v: '5.0' });
  });
});

describe('countConflicts', () => {
  test('counts records both sides hold in different revisions', () => {
    const local = [
      { id: 'a', createdAt: 1, name: 'x' },
      { id: 'b', createdAt: 1, name: 'y' },
      { id: 'c', createdAt: 1, counter: 1 },
    ];
    const remote = [
      { id: 'a', createdAt: 1, name: 'x' },
      { id: 'b', createdAt: 1, name: 'z' },
      // Counters merge apart from revisions: not a conflict.
      { id: 'c', createdAt: 1, counter: 9, syncSource: 'peer' },
      { id: 'd', createdAt: 1 },
    ];
    expect(countConflicts(local, remote)).toBe(1);
  });
});
