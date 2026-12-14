// End-to-end: what the popup shows around a locked vault, in a real Chromium.
//
//   npm run build:chrome && node tests/e2e/popup-lock.test.cjs
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { chromium } = require('playwright');

const DIST = path.resolve(__dirname, '../../dist');
const PASSPHRASE = 'correct horse battery staple 42';
const SCREENS = ['#lock-screen', '#setup-screen', '#main-container'];

let context;
let extensionId;

async function visibleScreens(page) {
  const shown = [];
  for (const selector of SCREENS) {
    if (await page.locator(selector).isVisible()) {
      shown.push(selector);
    }
  }
  return shown;
}

before(async () => {
  assert.ok(fs.existsSync(path.join(DIST, 'manifest.json')), 'run npm run build:chrome first');

  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fenko-vault-e2e-lock-'));
  context = await chromium.launchPersistentContext(userDataDir, {
    channel: 'chromium',
    headless: true,
    args: [`--disable-extensions-except=${DIST}`, `--load-extension=${DIST}`],
  });

  const worker = context.serviceWorkers()[0] || (await context.waitForEvent('serviceworker'));
  extensionId = new URL(worker.url()).host;

  // Set a passphrase, then lock: every test starts from a locked vault.
  const page = await context.newPage();
  await page.goto(`chrome-extension://${extensionId}/options.html`);
  const results = await page.evaluate(async (password) => {
    const setup = await chrome.runtime.sendMessage({
      type: 'SETUP_MASTER_PASSWORD',
      payload: { password },
    });
    const lock = await chrome.runtime.sendMessage({ type: 'LOCK_SECURE_STORAGE' });
    return { setup, lock };
  }, PASSPHRASE);
  assert.equal(results.setup.success, true, JSON.stringify(results.setup));
  assert.equal(results.lock.success, true, JSON.stringify(results.lock));
  await page.close();
});

after(async () => {
  await context?.close();
});

test('shows no screen before the popup script has picked one', async () => {
  const page = await context.newPage();
  // The script never runs, as while it still waits for the background.
  await page.route('**/popup.js', (route) => route.abort());
  await page.goto(`chrome-extension://${extensionId}/popup.html`);

  assert.deepEqual(await visibleScreens(page), []);
  await page.close();
});

test('shows the lock screen for a locked vault', async () => {
  const page = await context.newPage();
  await page.goto(`chrome-extension://${extensionId}/popup.html`);
  await page.locator('#lock-screen').waitFor({ state: 'visible' });

  assert.deepEqual(await visibleScreens(page), ['#lock-screen']);
  await page.close();
});

for (const failure of ['rejects', 'answers with an error']) {
  test(`stays locked when the lock-state check ${failure}`, async () => {
    const page = await context.newPage();
    await page.addInitScript((mode) => {
      const send = chrome.runtime.sendMessage.bind(chrome.runtime);
      chrome.runtime.sendMessage = (message, ...rest) => {
        if (message?.type !== 'IS_SECURE_STORAGE_UNLOCKED') {
          return send(message, ...rest);
        }
        if (mode === 'rejects') {
          return Promise.reject(new Error('Could not establish connection.'));
        }
        return Promise.resolve({ success: false, error: 'boom' });
      };
    }, failure);
    await page.goto(`chrome-extension://${extensionId}/popup.html`);
    await page.locator('#lock-screen').waitFor({ state: 'visible', timeout: 5000 });

    assert.deepEqual(await visibleScreens(page), ['#lock-screen']);
    await page.close();
  });
}
