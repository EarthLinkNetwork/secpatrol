import { existsSync } from 'node:fs';
import { join } from 'node:path';

/** dist/ is built once by tests/global-setup.ts; an e2e file only checks that it is there. */
export function requireBuilt(root: string): void {
  if (!existsSync(join(root, 'dist', 'cli.js'))) {
    throw new Error('dist/cli.js is missing: run the tests through vitest.config.ts (its globalSetup builds dist/ once)');
  }
}
