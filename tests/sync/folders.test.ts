/**
 * Folders: tree rules (depth cap, cycles, delete semantics), the merge, and
 * convergence whatever order peers' states arrive in.
 */

import {
  createFolder,
  deleteFolder,
  fileRecord,
  folderLookup,
  folderTree,
  mergeFolderState,
  moveFolder,
  readFolderState,
  renameFolder,
  restoreFolders,
  FolderError,
  FolderErrorCode,
  MAX_FOLDER_DEPTH,
  type FolderNode,
  type FolderState,
} from '../../src/sync/folders';
import { readFileSync } from 'fs';
import { join } from 'path';
import { canonical } from '../../src/sync/merge';

const EMPTY: FolderState = { folders: [], memberships: [] };

interface FixtureCase {
  name: string;
  local: unknown;
  remote: unknown;
  folders: Record<string, { updatedAt: number; deleted: boolean }>;
  tree: FolderNode[];
  filed?: Record<string, string | null>;
}

const fixtures: { cases: FixtureCase[] } = JSON.parse(
  readFileSync(join(__dirname, 'folder-fixtures.json'), 'utf8')
);

const byId = (a: { id: string }, b: { id: string }) => (a.id < b.id ? -1 : 1);

/** The last folder created, e.g. to nest the next one under it. */
function newest(state: FolderState): string {
  return state.folders[state.folders.length - 1].id;
}

function chain(depth: number): { state: FolderState; ids: string[] } {
  let state = EMPTY;
  const ids: string[] = [];
  for (let level = 0; level < depth; level++) {
    state = createFolder(state, `Level ${level + 1}`, ids[level - 1] ?? null, 100 + level);
    ids.push(newest(state));
  }
  return { state, ids };
}

function codeOf(edit: () => unknown): FolderErrorCode | null {
  try {
    edit();
    return null;
  } catch (error) {
    if (!(error instanceof FolderError)) throw error;
    return error.code;
  }
}

/** Order-free form of a merged state, for comparing devices. */
function snapshot(state: FolderState): string {
  const folders = state.folders.map(canonical).sort();
  const memberships = state.memberships.map(canonical).sort();
  const tree = folderTree(state.folders)
    .map((node) => `${node.id}<${node.parentId}@${node.depth}`)
    .sort();
  return JSON.stringify({ folders, memberships, tree });
}

describe('shared folder merge fixtures', () => {
  it.each(fixtures.cases.map((item) => [item.name, item]))('%s', (_name, fixture) => {
    for (const [first, second] of [
      [fixture.local, fixture.remote],
      [fixture.remote, fixture.local],
    ]) {
      const merged = mergeFolderState(first, second);

      const winners = Object.fromEntries(
        merged.folders.map((folder) => [
          folder.id,
          { updatedAt: folder.updatedAt, deleted: folder.deleted === true },
        ])
      );
      expect(winners).toEqual(fixture.folders);
      expect([...folderTree(merged.folders)].sort(byId)).toEqual([...fixture.tree].sort(byId));

      const folderOf = folderLookup(merged);
      for (const [key, folder] of Object.entries(fixture.filed || {})) {
        const [kind, id] = key.split(':') as ['passkey' | 'totp', string];
        expect(folderOf(kind, id)).toBe(folder);
      }
    }
  });

  it('keeps fields it does not know, so a newer client loses nothing', () => {
    const malformed = fixtures.cases.find((item) => item.name.startsWith('malformed'));
    const merged = mergeFolderState(malformed.local, malformed.remote);

    expect(merged.folders[0]).toMatchObject({ id: 's', parentId: null, chains: ['c1'] });
  });
});

describe('the depth cap', () => {
  it(`allows ${MAX_FOLDER_DEPTH} levels and refuses a fifth`, () => {
    const { state, ids } = chain(MAX_FOLDER_DEPTH);

    expect(folderTree(state.folders).map((node) => node.depth)).toEqual([1, 2, 3, 4]);
    expect(codeOf(() => createFolder(state, 'Too deep', ids[MAX_FOLDER_DEPTH - 1]))).toBe(
      FolderErrorCode.Depth
    );
  });

  it('refuses a move that would push a subtree past the cap', () => {
    const { state: deep, ids } = chain(3);
    let state = createFolder(deep, 'Outer', null, 200);
    const outer = newest(state);
    state = createFolder(state, 'Inner', outer, 201);

    // A two-level subtree fits under depth 2, not under depth 3.
    expect(codeOf(() => moveFolder(state, outer, ids[2]))).toBe(FolderErrorCode.Depth);
    const moved = moveFolder(state, outer, ids[1], 300);
    expect(Math.max(...folderTree(moved.folders).map((node) => node.depth))).toBe(4);
  });
});

describe('cycles', () => {
  it('refuses a move into the folder itself or anything below it', () => {
    const { state, ids } = chain(3);

    expect(codeOf(() => moveFolder(state, ids[0], ids[0]))).toBe(FolderErrorCode.Cycle);
    expect(codeOf(() => moveFolder(state, ids[0], ids[2]))).toBe(FolderErrorCode.Cycle);
    expect(codeOf(() => moveFolder(state, ids[2], ids[0]))).toBeNull();
  });

  it('never shows a cycle, even when peers merge one in', () => {
    const { state, ids } = chain(2);
    const mine = moveFolder(state, ids[0], null, 500);
    const theirs = moveFolder(moveFolder(state, ids[1], null, 400), ids[0], ids[1], 600);
    const merged = mergeFolderState(mine, theirs);

    const tree = folderTree(merged.folders);
    expect(tree).toHaveLength(2);
    expect(tree.filter((node) => node.parentId === null).length).toBeGreaterThan(0);
  });
});

describe('deleting', () => {
  it('moves a deleted folder’s records and subfolders to its parent', () => {
    const { state: base, ids } = chain(3);
    let state = fileRecord(base, 'passkey', 'pk-1', ids[1], 300);
    state = fileRecord(state, 'totp', 'totp-1', ids[2], 300);

    state = deleteFolder(state, ids[1], 400);

    const tree = folderTree(state.folders);
    expect(tree.map((node) => node.id)).toEqual([ids[0], ids[2]]);
    expect(tree[1]).toMatchObject({ parentId: ids[0], depth: 2 });
    const folderOf = folderLookup(state);
    expect(folderOf('passkey', 'pk-1')).toBe(ids[0]);
    expect(folderOf('totp', 'totp-1')).toBe(ids[2]);
  });

  it('moves the contents of a top-level folder to the root', () => {
    const { state: base, ids } = chain(2);
    const state = deleteFolder(fileRecord(base, 'passkey', 'pk-1', ids[0], 300), ids[0], 400);

    expect(folderTree(state.folders)).toEqual([
      { id: ids[1], name: 'Level 2', parentId: null, depth: 1 },
    ]);
    expect(folderLookup(state)('passkey', 'pk-1')).toBeNull();
  });

  it('keeps a tombstone so a peer that still has the folder cannot bring it back', () => {
    const { state, ids } = chain(1);
    const deleted = deleteFolder(state, ids[0], 400);

    expect(folderTree(mergeFolderState(state, deleted).folders)).toEqual([]);
    expect(folderTree(mergeFolderState(deleted, state).folders)).toEqual([]);
  });

  it('removes a deleted record’s membership', () => {
    const { state: base, ids } = chain(1);
    const filed = fileRecord(base, 'passkey', 'pk-1', ids[0], 300);
    const unfiled = fileRecord(filed, 'passkey', 'pk-1', null, 400);

    expect(folderLookup(unfiled)('passkey', 'pk-1')).toBeNull();
    expect(folderLookup(mergeFolderState(filed, unfiled))('passkey', 'pk-1')).toBeNull();
  });

  it('writes nothing to unfile a record that was never filed', () => {
    const { state } = chain(1);

    expect(fileRecord(state, 'totp', 'totp-1', null)).toBe(state);
  });

  it('refuses to file into a deleted folder', () => {
    const { state, ids } = chain(1);
    const deleted = deleteFolder(state, ids[0], 400);

    expect(codeOf(() => fileRecord(deleted, 'passkey', 'pk-1', ids[0]))).toBe(
      FolderErrorCode.Missing
    );
  });
});

describe('edits', () => {
  it('trims names and refuses an empty one', () => {
    const state = createFolder(EMPTY, '  Work  ', null);

    expect(state.folders[0].name).toBe('Work');
    expect(codeOf(() => createFolder(EMPTY, '   ', null))).toBe(FolderErrorCode.Name);
    expect(codeOf(() => renameFolder(state, newest(state), ''))).toBe(FolderErrorCode.Name);
  });

  it('stamps each edit after the last one, even when the clock is behind', () => {
    const state = createFolder(EMPTY, 'Work', null, 1000);
    const renamed = renameFolder(state, newest(state), 'Office', 10);

    expect(renamed.folders[0].updatedAt).toBe(1001);
  });

  it('refuses edits to a folder that does not exist', () => {
    expect(codeOf(() => renameFolder(EMPTY, 'nope', 'x'))).toBe(FolderErrorCode.Missing);
    expect(codeOf(() => moveFolder(EMPTY, 'nope', null))).toBe(FolderErrorCode.Missing);
    expect(codeOf(() => deleteFolder(EMPTY, 'nope'))).toBe(FolderErrorCode.Missing);
  });

  it('reads nothing from storage that is not folder state', () => {
    expect(readFolderState(undefined)).toEqual(EMPTY);
    expect(readFolderState('garbage')).toEqual(EMPTY);
    expect(readFolderState({ folders: {}, memberships: 'x' })).toEqual(EMPTY);
  });
});

describe('restoring a backup', () => {
  const backupOf = () => {
    let state = createFolder(EMPTY, 'Work', null, 100);
    const work = newest(state);
    state = fileRecord(state, 'passkey', 'pk-1', work, 110);
    state = fileRecord(state, 'totp', 'totp-1', work, 110);
    return { state, work };
  };

  it('brings back a folder deleted since, and puts a restored record back in it', () => {
    const { state: backup, work } = backupOf();
    let local = deleteFolder(backup, work, 500);
    local = fileRecord(local, 'passkey', 'pk-1', null, 500);

    const restored = restoreFolders(local, backup, (kind) => kind === 'passkey', 600);

    expect(folderTree(restored.folders).map((node) => node.name)).toEqual(['Work']);
    expect(folderLookup(restored)('passkey', 'pk-1')).toBe(work);
    expect(restored.folders[0].updatedAt).toBeGreaterThan(500);
  });

  it('keeps the vault’s own version of a folder it still has', () => {
    const { state: backup, work } = backupOf();
    const local = renameFolder(backup, work, 'Office', 500);

    const restored = restoreFolders(local, backup, () => false, 600);

    expect(folderTree(restored.folders)[0].name).toBe('Office');
  });

  it('files a record that was not restored only when the vault has no filing for it', () => {
    const { state: backup, work } = backupOf();
    let local = createFolder(EMPTY, 'Home', null, 50);
    local = fileRecord(local, 'totp', 'totp-1', newest(local), 60);

    const restored = restoreFolders(local, backup, () => false, 600);
    const folderOf = folderLookup(restored);

    expect(folderOf('totp', 'totp-1')).toBe(newest(local));
    expect(folderOf('passkey', 'pk-1')).toBe(work);
  });

  it('keeps a deleted folder’s records and subfolders under its parent', () => {
    // P > F > C, x filed in F, then F deleted: C and x resolve to P.
    let backup = createFolder(EMPTY, 'P', null, 100);
    const p = newest(backup);
    backup = createFolder(backup, 'F', p, 110);
    const f = newest(backup);
    backup = createFolder(backup, 'C', f, 120);
    const c = newest(backup);
    backup = fileRecord(backup, 'totp', 'x', f, 130);
    backup = deleteFolder(backup, f, 140);

    const restored = restoreFolders(EMPTY, backup, () => true, 600);

    expect(folderTree(restored.folders)).toEqual(folderTree(backup.folders));
    expect(folderTree(restored.folders).find((node) => node.id === c)?.parentId).toBe(p);
    expect(folderLookup(restored)('totp', 'x')).toBe(p);
  });

  it('leaves the vault’s own version of a folder the backup has deleted', () => {
    const { state: local, work } = backupOf();
    const backup = deleteFolder(local, work, 500);

    const restored = restoreFolders(local, backup, () => false, 600);

    expect(folderTree(restored.folders).map((node) => node.id)).toEqual([work]);
  });
});

describe('convergence', () => {
  // Small deterministic PRNG, so a failure reproduces.
  function random(seed: number): () => number {
    let value = seed;
    return () => {
      value = (value * 1103515245 + 12345) % 2147483648;
      return value / 2147483648;
    };
  }

  function permutations<T>(items: T[]): T[][] {
    if (items.length <= 1) return [items];
    return items.flatMap((item, index) =>
      permutations([...items.slice(0, index), ...items.slice(index + 1)]).map((rest) => [
        item,
        ...rest,
      ])
    );
  }

  /** One device's offline session: a run of random edits from the shared start. */
  function session(start: FolderState, next: () => number, clock: number): FolderState {
    let state = start;
    for (let step = 0; step < 12; step++) {
      const live = folderTree(state.folders);
      const pick = () => (live.length ? live[Math.floor(next() * live.length)].id : null);
      const now = clock + step;
      const roll = next();
      try {
        if (roll < 0.3 || live.length === 0) {
          state = createFolder(
            state,
            `F${Math.floor(next() * 5)}`,
            next() < 0.5 ? pick() : null,
            now
          );
        } else if (roll < 0.5) {
          state = moveFolder(state, pick(), next() < 0.3 ? null : pick(), now);
        } else if (roll < 0.6) {
          state = deleteFolder(state, pick(), now);
        } else if (roll < 0.7) {
          state = renameFolder(state, pick(), `R${Math.floor(next() * 5)}`, now);
        } else {
          const record = `r${Math.floor(next() * 4)}`;
          state = fileRecord(state, next() < 0.5 ? 'passkey' : 'totp', record, pick(), now);
        }
      } catch (error) {
        if (!(error instanceof FolderError)) throw error;
      }
    }
    return state;
  }

  it.each([1, 2, 3, 4, 5, 6, 7, 8])('converges for any delivery order (seed %i)', (seed) => {
    const next = random(seed);
    const start = session(EMPTY, next, 1000);
    // Overlapping clocks, so equal timestamps and concurrent edits both occur.
    const devices = [0, 1, 2].map(() => session(start, next, 2000));

    const results = new Set<string>();
    for (const order of permutations(devices)) {
      const merged = order.reduce<FolderState>((state, device) => mergeFolderState(state, device), {
        ...EMPTY,
      });
      results.add(snapshot(merged));

      const tree = folderTree(merged.folders);
      const ids = new Set(tree.map((node) => node.id));
      for (const node of tree) {
        expect(node.depth).toBeLessThanOrEqual(MAX_FOLDER_DEPTH);
        expect(node.parentId === null || ids.has(node.parentId)).toBe(true);
      }
    }
    expect(results.size).toBe(1);

    // Delivery that repeats or goes back and forth changes nothing either.
    const [a, b, c] = devices;
    const twice = mergeFolderState(mergeFolderState(mergeFolderState(a, b), c), b);
    expect(snapshot(twice)).toBe([...results][0]);
  });
});
