import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['tests/**/*.test.ts'],
    testTimeout: 120_000,
    // Builds dist/ once before every file (the e2e files run dist/cli.js in parallel).
    globalSetup: ['tests/global-setup.ts'],
  },
});
