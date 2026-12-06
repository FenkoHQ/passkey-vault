/**
 * Hybrid logical clock for sync v5 record ordering.
 *
 * A record carries `hlc` beside `updatedAt`. The clock is wall time plus a
 * counter, so an edit made after seeing a peer's edit always sorts after it,
 * even on a device whose clock runs slow:
 *
 *   "0193a4c2f000-0002-9f86d081884c7d659a2feaa0c55ad015"
 *    └ wall ms (hex 12) ┘ └ counter ┘ └ device id ┘
 *
 * Fixed-width hex makes plain string comparison the clock order.
 *
 * Writers set updatedAt to the clock's wall time. A client that predates
 * v5 rewrites updatedAt but carries the old hlc along, so an hlc whose wall
 * time no longer equals updatedAt is stale and the record falls back to the
 * updatedAt rule.
 */

import { type RecordOrder } from './merge';
import { SYNC_V5_MAX_SKEW_MS } from './protocol';

const TIME_DIGITS = 12;
const COUNTER_DIGITS = 4;
const MAX_COUNTER = 0xffff;
const HLC_PATTERN = /^([0-9a-f]{12})-([0-9a-f]{4})-(\S+)$/;

interface Clock {
  time: number;
  counter: number;
}

function parse(value: unknown): Clock | null {
  if (typeof value !== 'string') {
    return null;
  }
  const match = HLC_PATTERN.exec(value);
  if (!match) {
    return null;
  }
  return { time: parseInt(match[1], 16), counter: parseInt(match[2], 16) };
}

function format(clock: Clock, node: string): string {
  const time = clock.time.toString(16).padStart(TIME_DIGITS, '0');
  const counter = clock.counter.toString(16).padStart(COUNTER_DIGITS, '0');
  return `${time}-${counter}-${node}`;
}

// The next reading after `last`, at or after `time`.
function advance(last: Clock | null, time: number): Clock {
  if (!last || time > last.time) {
    return { time, counter: 0 };
  }
  if (last.counter >= MAX_COUNTER) {
    return { time: last.time + 1, counter: 0 };
  }
  return { time: last.time, counter: last.counter + 1 };
}

/** Wall time of a clock reading, for the record's updatedAt. */
export function hlcTime(value: string): number {
  return parse(value)?.time ?? NaN;
}

/** Clock reading for a local edit, after the device's last reading `last`. */
export function tickHlc(last: string | null, node: string, now = Date.now()): string {
  return format(advance(parse(last), now), node);
}

/**
 * Fold a peer's reading into the local clock. A reading too far ahead of
 * this device's wall time is ignored, so one bad clock cannot drag every
 * device into the future.
 */
export function receiveHlc(
  local: string | null,
  remote: string,
  node: string,
  now = Date.now()
): string {
  const mine = parse(local);
  const theirs = parse(remote);
  const trusted = theirs && theirs.time <= now + SYNC_V5_MAX_SKEW_MS ? theirs : null;

  let latest = mine;
  if (trusted && (!latest || remote > (local as string))) {
    latest = trusted;
  }
  return format(advance(latest, now), node);
}

// Writer tag for a local edit. Only breaks ties between two edits stamped in
// the same millisecond, so it need not name the device.
function writerTag(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(8));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Stamp a local edit of `record`. `previous` holds every revision this edit
 * follows: the local copy it replaces, deletions as { createdAt: deletedAt }.
 * The clock lands after all of them, and after the wall clock, so the edit
 * wins over them on every device even when this one's clock runs slow:
 *
 *   phone edits at T ──sync──> laptop (clock T-5min) edits ──> hlc T+1, wins
 */
export function stampEdit<T extends { createdAt: number; updatedAt?: number; hlc?: string }>(
  record: T,
  previous: Array<{ createdAt: number; updatedAt?: number; hlc?: string }> = [],
  now = Date.now()
): T {
  let last: string | null = null;
  let floor = -Infinity;
  for (const item of [record, ...previous]) {
    floor = Math.max(floor, item.updatedAt ?? item.createdAt);
    const clock = recordClock(item);
    if (clock && (!last || clock > last)) {
      last = clock;
    }
  }
  const hlc = tickHlc(last, writerTag(), Math.max(now, floor + 1));
  return { ...record, hlc, updatedAt: hlcTime(hlc) };
}

function recordClock(record: { hlc?: string; updatedAt?: number }): string | null {
  const clock = parse(record.hlc);
  if (!clock || clock.time !== record.updatedAt) {
    return null;
  }
  return record.hlc as string;
}

/**
 * Merge order for mergeRecords: compare clocks when both revisions carry a
 * current one, otherwise defer to updatedAt.
 *
 * A revision timed beyond the skew bound loses to any revision within it,
 * whichever side holds it, and a deletion within the bound removes it. A
 * record first seen from a bad clock is still kept, so nothing is lost, but
 * it cannot outlive an honest edit or deletion. A deletion beyond the bound
 * removes nothing. Both can win once this device's clock catches up.
 */
export function hlcOrder(now = Date.now()): RecordOrder {
  const ahead = (time: number) => time > now + SYNC_V5_MAX_SKEW_MS;
  const aheadRecord = (record: { createdAt: number; updatedAt?: number }) =>
    ahead(record.updatedAt ?? record.createdAt);

  return {
    newer(incoming, current) {
      if (aheadRecord(incoming) !== aheadRecord(current)) {
        return aheadRecord(current);
      }
      const theirs = recordClock(incoming);
      const mine = recordClock(current);
      if (!theirs || !mine || theirs === mine) {
        return null;
      }
      return theirs > mine;
    },
    deletes(deletion, record) {
      if (ahead(deletion.deletedAt)) {
        return false;
      }
      return aheadRecord(record) ? true : null;
    },
  };
}
