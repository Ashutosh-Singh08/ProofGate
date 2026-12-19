import { defineConfig } from 'vitest/config';

/**
 * Extension suite.
 *
 * `src/extension.ts` and `src/attack-path-view.ts` import the `vscode` module
 * and cannot be loaded outside an editor host, so the tests cover the pure
 * modules only (status bar, attack-path model, watchdog, server-path).
 */
export default defineConfig({
  test: {
    include: ['test/**/*.test.ts'],
    exclude: ['node_modules/**', 'dist/**'],
    testTimeout: 20_000,
  },
});
