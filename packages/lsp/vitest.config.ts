import { defineConfig } from 'vitest/config';

/**
 * Suite for `@proofgate/lsp`.
 *
 * The verify-bridge tests create real git worktrees and run `node --test`
 * inside them, so the timeout is generous; everything else is a fast unit test.
 */
export default defineConfig({
  test: {
    include: ['test/**/*.test.ts'],
    exclude: ['node_modules/**', 'dist/**'],
    testTimeout: 120_000,
    hookTimeout: 60_000,
  },
});
