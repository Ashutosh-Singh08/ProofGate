import { defineConfig } from 'vitest/config';

/**
 * Default suite: fast unit + fixture tests.
 *
 * The chaos/resilience suite lives in `test/resilience/` and is run separately
 * with `pnpm test:resilience` (longer timeouts, deliberate bad input).
 */
export default defineConfig({
  test: {
    include: ['test/**/*.test.ts'],
    exclude: ['test/resilience/**', 'node_modules/**', 'dist/**'],
    testTimeout: 30_000,
  },
});
