/**
 * Sync v5 ordering and convergence: the hybrid logical clock, the merge order
 * it gives mergeRecords, and the vault digest heartbeats carry.
 */

import { readFileSync } from 'fs';
import { join } from 'path';
import { hlcOrder, hlcTime, receiveHlc, tickHlc } from '../../src/sync/hlc';
import { mergeRecords, restoreRecord, vaultDigest } from '../../src/sync/merge';
import { SYNC_V5_MAX_SKEW_MS } from '../../src/sync/protocol';

interface Rec {
  id: string;
  createdAt: number;
  updatedAt?: number;
  hlc?: string;
  name?: string;
  counter?: number;
}

interface HlcCase {
  name: string;
  now: number;
  local: Rec;
  remote: Rec;
  winner: 'local' | 'remote';
  symmetric: boolean;
}

const fixtures = JSON.parse(readFileSync(join(__dirname, 'v5-fixtures.json'), 'utf8'));
const MINUTE = 60 * 1000;

function merge(local: Rec[], remote: Rec[], now: number): Rec[] {
  return mergeRecords(local, remote, [], 'passkey', hlcOrder(now));
}

describe('hybrid logical clock', () => {
  test('ticks forward with the wall clock and counts within one millisecond', () => {
    const first = tickHlc(null, 'aa', 1000);
    const second = tickHlc(first, 'aa', 1000);
    const third = tickHlc(second, 'aa', 999);

    expect(first).toBe('0000000003e8-0000-aa');
    expect(second).toBe('0000000003e8-0001-aa');
    expect(third > second).toBe(true);
    expect(hlcTime(tickHlc(third, 'aa', 5000))).toBe(5000);
  });

  test('a slow device that saw a later edit stamps its own edit after it', () => {
    const fast = tickHlc(null, 'fast', 50000);
    const slow = receiveHlc(tickHlc(null, 'slow', 1000), fast, 'slow', 1000);

    expect(slow > fast).toBe(true);
    expect(hlcTime(slow)).toBe(50000);
  });

  test('ignores a peer clock beyond the skew bound', () => {
    const ahead = tickHlc(null, 'bb', 1000 + SYNC_V5_MAX_SKEW_MS + 1);
    expect(hlcTime(receiveHlc(null, ahead, 'aa', 1000))).toBe(1000);

    const near = tickHlc(null, 'bb', 1000 + SYNC_V5_MAX_SKEW_MS);
    expect(hlcTime(receiveHlc(null, near, 'aa', 1000))).toBe(1000 + SYNC_V5_MAX_SKEW_MS);
  });

  test('a malformed or missing clock reads as no clock', () => {
    expect(hlcTime('not-a-clock')).toBeNaN();
    expect(tickHlc('garbage', 'aa', 7)).toBe('000000000007-0000-aa');
  });
});

describe('merge order with clocks', () => {
  test.each(fixtures.hlc as HlcCase[])('$name', (fixture) => {
    const expected = fixture.winner === 'local' ? fixture.local : fixture.remote;
    const [merged] = merge([fixture.local], [fixture.remote], fixture.now);
    expect(merged.name).toBe(expected.name);

    if (fixture.symmetric) {
      const [reversed] = merge([fixture.remote], [fixture.local], fixture.now);
      expect(reversed.name).toBe(expected.name);
    }
  });

  test('without an order, mergeRecords keeps the v4 rule', () => {
    // 'appName' sorts before 'hlc', so canonical order and clock order disagree.
    const base = { id: 'r', createdAt: 1, updatedAt: 1000 };
    const local = { ...base, appName: 'a', hlc: '0000000003e8-0002-aa', name: 'local' };
    const remote = { ...base, appName: 'z', hlc: '0000000003e8-0001-bb', name: 'remote' };
    expect(mergeRecords([local], [remote], [], 'passkey')[0].name).toBe('remote');
    expect(merge([local], [remote], 10000)[0].name).toBe('local');
  });

  test('a beyond-skew revision wins once the local clock catches up', () => {
    const local = { id: 'r', createdAt: 1, updatedAt: 0, hlc: tickHlc(null, 'aa', 0), name: 'a' };
    const late = 20 * MINUTE;
    const remote = {
      id: 'r',
      createdAt: 1,
      updatedAt: late,
      hlc: tickHlc(null, 'bb', late),
      name: 'b',
    };

    expect(merge([local], [remote], 0)[0].name).toBe('a');
    expect(merge([local], [remote], late)[0].name).toBe('b');
  });
});

describe('clock skew bound', () => {
  const NOW = 1_800_000_000_000;
  const YEAR = 365 * 24 * 60 * MINUTE;

  function revision(name: string, at: number, node: string): Rec {
    const hlc = tickHlc(null, node, at);
    return { id: 'r', createdAt: NOW, updatedAt: hlcTime(hlc), hlc, name };
  }

  test('a record first seen with a far-future clock loses to an honest edit', () => {
    const bad = revision('from-bad-clock', NOW + 50 * YEAR, 'bad');

    // A and C both take the unknown record as new.
    const onA = merge([], [bad], NOW);
    const onC = merge([], [bad], NOW);
    expect(onA[0].name).toBe('from-bad-clock');

    // A edits it; its clock ignored the bad reading.
    const aClock = receiveHlc(null, bad.hlc as string, 'aa', NOW + 1000);
    const hlc = tickHlc(aClock, 'aa', NOW + 1000);
    const edit = { ...bad, hlc, updatedAt: hlcTime(hlc), name: 'honest edit' };

    const cAfter = merge(onC, [edit], NOW + 2000);
    const aAfter = merge([edit], onA, NOW + 2000);
    expect(cAfter[0].name).toBe('honest edit');
    expect(aAfter[0].name).toBe('honest edit');
    expect(vaultDigest({ passkeys: cAfter, totpEntries: [] })).toBe(
      vaultDigest({ passkeys: aAfter, totpEntries: [] })
    );
  });

  test('a deletion within the bound removes a far-future record', () => {
    const bad = revision('from-bad-clock', NOW + 50 * YEAR, 'bad');
    const deletion = { kind: 'passkey' as const, id: 'r', deletedAt: NOW + 5000 };
    expect(mergeRecords([bad], [], [deletion], 'passkey', hlcOrder(NOW))).toEqual([]);
  });

  test('a far-future deletion removes nothing while beyond the bound', () => {
    const honest = revision('honest', NOW, 'aa');
    const deletion = { kind: 'passkey' as const, id: 'r', deletedAt: NOW + YEAR };
    expect(mergeRecords([honest], [], [deletion], 'passkey', hlcOrder(NOW))).toEqual([honest]);

    // Once the clock catches up it applies like any other deletion.
    expect(mergeRecords([honest], [], [deletion], 'passkey', hlcOrder(NOW + YEAR))).toEqual([]);
  });
});

describe('convergence', () => {
  // Three devices with skewed clocks edit the same records, each after
  // seeing some of the others' edits. Every delivery order must converge.
  const SKEW: Record<string, number> = { a: -3 * MINUTE, b: 0, c: 4 * MINUTE };
  const BASE = 1_000_000_000;

  function edits(): Rec[] {
    const clocks: Record<string, string | null> = { a: null, b: null, c: null };
    const out: Rec[] = [];
    const edit = (device: string, id: string, at: number, seen: Rec[] = []) => {
      const now = BASE + at + SKEW[device];
      for (const rec of seen) {
        clocks[device] = receiveHlc(clocks[device], rec.hlc as string, device, now);
      }
      clocks[device] = tickHlc(clocks[device], device, now);
      const hlc = clocks[device] as string;
      const rec = { id, createdAt: BASE, updatedAt: hlcTime(hlc), hlc, name: `${device}@${at}` };
      out.push(rec);
      return rec;
    };

    const c1 = edit('c', 'x', 0);
    const a1 = edit('a', 'x', 1000, [c1]);
    edit('b', 'x', 1000);
    edit('b', 'y', 2000);
    edit('c', 'y', 2000);
    edit('a', 'y', 2000, [a1]);
    edit('a', 'z', 3000);
    edit('a', 'z', 3000);
    return out;
  }

  function permutations<T>(items: T[]): T[][] {
    if (items.length <= 1) {
      return [items];
    }
    return items.flatMap((item, i) =>
      permutations([...items.slice(0, i), ...items.slice(i + 1)]).map((rest) => [item, ...rest])
    );
  }

  test('every delivery order reaches the same vault', () => {
    const all = edits();
    const now = BASE + 10 * MINUTE;
    const digests = new Set<string>();
    for (const order of permutations(all.slice(0, 7))) {
      let state: Rec[] = [];
      for (const rec of [...order, all[7]]) {
        state = merge(state, [rec], now);
      }
      digests.add(vaultDigest({ passkeys: state, totpEntries: [] }));
    }
    expect(digests.size).toBe(1);
  });

  test('an edit made after seeing another wins, even from the slow clock', () => {
    const all = edits();
    const final = all.reduce<Rec[]>((state, rec) => merge(state, [rec], BASE + MINUTE * 10), []);
    const x = final.find((rec) => rec.id === 'x');

    // 'a' runs 7 minutes behind 'c' but edited x after receiving c's edit.
    // Under the updatedAt rule c's edit would win.
    expect(x?.name).toBe('a@1000');
  });
});

describe('vault digest', () => {
  const { vault, digest } = fixtures.digest;

  function shuffled<T>(items: T[]): T[] {
    return [...items].reverse();
  }

  function reordered(record: Record<string, unknown>): Record<string, unknown> {
    return Object.fromEntries(Object.entries(record).reverse());
  }

  test('matches the cross-platform vector', () => {
    expect(vaultDigest(vault)).toBe(digest);
  });

  test('ignores array order, key order and device-local fields', () => {
    const other = {
      passkeys: shuffled(vault.passkeys).map((p: Rec) => ({
        ...reordered(p as unknown as Record<string, unknown>),
        syncSource: 'another-device',
        syncTimestamp: 123,
        counter: 42,
      })),
      totpEntries: vault.totpEntries,
      deletions: shuffled(vault.deletions),
      folders: {
        folders: shuffled(vault.folders.folders),
        memberships: shuffled(vault.folders.memberships),
      },
    };
    expect(vaultDigest(other as typeof vault)).toBe(digest);
  });

  test('changes with any synced field', () => {
    const renamed = { ...vault, totpEntries: [{ ...vault.totpEntries[0], issuer: 'Other' }] };
    const refiled = {
      ...vault,
      folders: { ...vault.folders, memberships: vault.folders.memberships.slice(1) },
    };
    expect(vaultDigest(renamed)).not.toBe(digest);
    expect(vaultDigest(refiled)).not.toBe(digest);
    expect(vaultDigest({ ...vault, deletions: [] })).not.toBe(digest);
  });
});

describe('local edits', () => {
  const T = 1_700_000_000_000;

  afterEach(() => jest.restoreAllMocks());

  test("an edit made after receiving a peer's edit wins even on a slow clock", () => {
    const fromPhone: Rec = {
      id: 'r',
      createdAt: 1,
      updatedAt: T,
      hlc: tickHlc(null, 'phone', T),
      name: 'phone',
    };
    // The laptop runs five minutes slow and imports its own copy over the phone's.
    jest.spyOn(Date, 'now').mockReturnValue(T - 5 * MINUTE);
    const laptop = restoreRecord(
      { id: 'r', createdAt: 1, updatedAt: 10, name: 'laptop' } as Rec,
      [],
      'passkey',
      fromPhone
    );

    expect(laptop.hlc).toBeDefined();
    expect(hlcTime(laptop.hlc as string)).toBe(laptop.updatedAt);
    expect(merge([fromPhone], [laptop], T)[0].name).toBe('laptop');
    expect(merge([laptop], [fromPhone], T - 5 * MINUTE)[0].name).toBe('laptop');
  });

  test('a restored record still follows its own deletion', () => {
    jest.spyOn(Date, 'now').mockReturnValue(T);
    const restored = restoreRecord(
      { id: 'r', createdAt: 1 } as Rec,
      [{ kind: 'passkey', id: 'r', deletedAt: T + MINUTE }],
      'passkey'
    );
    expect(restored.updatedAt).toBe(T + MINUTE + 1);
    expect(hlcTime(restored.hlc as string)).toBe(restored.updatedAt);
  });
});
