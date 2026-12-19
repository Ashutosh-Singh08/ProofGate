import { defineConfig } from 'vitest/config';

/**
 * Resilience / chaos suite.
 *
 * The directory is empty until milestone 3 adds the broken-syntax,
 * circular-call, missing-tsconfig, non-git, corrupt-cache and hanging-test
 * cases, so the run passes with no tests for now.
 */
export default defineConfig({
  test: {
    include: ['test/resilience/**/*.test.ts'],
    passWithNoTests: true,
    testTimeout: 30_000,
  },
});
