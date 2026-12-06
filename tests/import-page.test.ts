/**
 * The import page sends a backup whose records are all in the vault already
 * when it still carries folders: on a device that got its records over v4
 * sync, a backup is the only way to bring the folder tree across.
 */

import { readFileSync } from 'fs';
import { join } from 'path';

jest.mock('../src/i18n', () => ({
  initAndLocalize: jest.fn().mockResolvedValue('en'),
  t: (key: string) => key,
  formatCount: (key: string) => key,
}));
jest.mock('../src/theme', () => ({ initTheme: jest.fn().mockResolvedValue(undefined) }));

const FOLDERS = {
  folders: [{ id: 'work', name: 'Work', parentId: null, createdAt: 1, updatedAt: 1 }],
  memberships: [{ recordKind: 'totp', recordId: 'x', folderId: 'work', updatedAt: 1 }],
};

// Every record is a duplicate; only the folders are new.
const ONLY_FOLDERS = {
  format: 'fenko',
  formatLabel: 'Fenko backup',
  passkeys: [],
  totpEntries: [],
  duplicatePasskeys: 0,
  duplicateTotp: 1,
  backupRepairs: [],
  warnings: [],
  folders: FOLDERS,
};

jest.mock('../src/porting', () => ({
  acceptedExtensions: () => ['.json'],
  parseImport: jest.fn(() => ({})),
  materialize: jest.fn(async () => ONLY_FOLDERS),
  passkeyCsvTemplate: () => '',
  totpCsvTemplate: () => '',
}));

const chromeMock = (window as unknown as { chrome: { runtime: { sendMessage: jest.Mock } } })
  .chrome;

const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

async function chooseFile(): Promise<void> {
  const input = document.getElementById('file-input') as HTMLInputElement;
  const file = { name: 'backup.json', text: async () => '{"vault":{}}' };
  Object.defineProperty(input, 'files', { value: [file], configurable: true });
  input.dispatchEvent(new Event('change'));
  for (let i = 0; i < 5; i++) {
    await settle();
  }
}

beforeAll(() => {
  const html = readFileSync(join(__dirname, '../src/ui/import.html'), 'utf8');
  document.body.innerHTML = html.slice(html.indexOf('<body'), html.lastIndexOf('</body>'));
  chromeMock.runtime.sendMessage.mockImplementation(async (message: { type: string }) => {
    if (message.type === 'IMPORT_VAULT') {
      return { success: true, passkeys: 0, totpEntries: 0, backupRepaired: 0 };
    }
    return { success: true, passkeys: [], entries: [] };
  });
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  require('../src/ui/import');
});

it('offers and sends the folders of a backup with nothing else new', async () => {
  await chooseFile();

  const actions = document.getElementById('actions') as HTMLElement;
  expect(actions.classList.contains('hidden')).toBe(false);
  expect(document.getElementById('status')?.textContent).toBe('importFolders');

  (document.getElementById('import-btn') as HTMLButtonElement).click();
  await settle();

  const sent = chromeMock.runtime.sendMessage.mock.calls
    .map(([message]) => message)
    .find((message) => message.type === 'IMPORT_VAULT');
  expect(sent?.payload.folders).toEqual(FOLDERS);
  expect(document.getElementById('status')?.textContent).toBe('importFoldersRestored');
});
