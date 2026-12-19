import { defineConfig } from 'vitest/config';

/**
 * Milestone 7 suite.
 *
 * `test/pg-integration.test.ts` and `test/redis-integration.test.ts` probe the
 * real services first and skip themselves honestly when they are unreachable —
 * they never fake a result.
 */
export default defineConfig({
  test: {
    include: ['test/**/*.test.ts'],
    exclude: ['node_modules/**', 'dist/**'],
    testTimeout: 120_000,
    hookTimeout: 120_000,
    pool: 'forks',
    poolOptions: {
      forks: { singleFork: true },
    },
  },
});
