/**
 * The backup-version and key-type refusals are translated in every locale,
 * not English text shown inside an otherwise translated import page.
 */

import { initI18n, t } from '../src/i18n';

const chromeMock = (window as unknown as { chrome: Record<string, any> }).chrome;

const LOCALES = ['ru', 'zh_CN', 'ar', 'fa', 'es', 'fr'];
const KEYS = ['importBackupTooNew', 'importUnsupportedAlgorithm'];
const PARAMS = { site: 'example.com', algorithm: '-8' };

async function textIn(language: string, key: string): Promise<string> {
  chromeMock.storage.local.get.mockResolvedValue({ ui_language: language });
  await initI18n({ applyToDocument: false });
  return t(key, PARAMS);
}

describe.each(LOCALES)('%s', (locale) => {
  it.each(KEYS)('translates %s', async (key) => {
    const english = await textIn('en', key);
    const local = await textIn(locale, key);

    expect(local).not.toBe(english);
  });

  it('keeps the site and algorithm in the key-type refusal', async () => {
    const text = await textIn(locale, 'importUnsupportedAlgorithm');

    expect(text).toContain(PARAMS.site);
    expect(text).toContain(PARAMS.algorithm);
  });
});
