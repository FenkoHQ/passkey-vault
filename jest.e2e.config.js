// End-to-end tests in a real Chromium with the built extension. They need a
// local Chrome and openssl, so `npm test` leaves them out; run
// `npm run test:e2e:webauthn` (which builds dist/ first).
module.exports = {
  preset: 'ts-jest',
  testEnvironment: 'node',
  testMatch: ['<rootDir>/tests/e2e/**/*.e2e.ts'],
  // The @noble packages ship ES modules only, as in the unit test config.
  transform: { '^.+\\.[tj]s$': ['ts-jest', { tsconfig: { allowJs: true } }] },
  transformIgnorePatterns: ['node_modules/(?!@noble/)'],
  testTimeout: 120000,
  maxWorkers: 1,
};
