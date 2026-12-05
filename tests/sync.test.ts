import { execFileSync } from 'child_process';
import { resolve } from 'path';

test('browser and mobile sync regressions', () => {
  // execFileSync throws on test failure, independent of the reporter's format.
  execFileSync(process.execPath, [resolve('tests/sync/regression.test.cjs')], {
    encoding: 'utf8',
    timeout: 120000,
  });
}, 125000);

test('shared sync core keeps the v4 wire format', () => {
  execFileSync(process.execPath, [resolve('tests/sync/core.test.cjs')], {
    encoding: 'utf8',
    timeout: 30000,
  });
}, 35000);

test('sync v5 protocol core', () => {
  execFileSync(process.execPath, [resolve('tests/sync/v5.test.cjs')], {
    encoding: 'utf8',
    timeout: 30000,
  });
}, 35000);

test('sync v5 integration and the v4 bridge', () => {
  execFileSync(process.execPath, [resolve('tests/sync/bridge.test.cjs')], {
    encoding: 'utf8',
    timeout: 120000,
  });
}, 125000);
