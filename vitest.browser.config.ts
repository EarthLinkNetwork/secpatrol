// Browser checks of the dashboard page (ADR-0008): run with
//   npx playwright install chromium && npx vitest run -c vitest.browser.config.ts
// Kept out of the default run (which has no browser).
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['tests/browser/**/*.browser.ts'],
    testTimeout: 180_000,
    hookTimeout: 180_000,
    fileParallelism: false,
  },
});
