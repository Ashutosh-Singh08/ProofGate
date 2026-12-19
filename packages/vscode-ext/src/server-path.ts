/**
 * Locating the language server entry point (pure — no `vscode` import).
 *
 * Resolution order:
 *
 * 1. `PROOFGATE_LSP_SERVER` — explicit override, e.g. for a packaged build or a
 *    developer running a different server build.
 * 2. `<extension>/dist/server/bin.js` — **how a packaged build embeds it**: the
 *    release pipeline runs `tsc -b packages/lsp` and copies `packages/lsp/dist`
 *    into `packages/vscode-ext/dist/server`, so the extension ships one
 *    self-contained folder with no workspace dependency.
 * 3. `<extension>/../lsp/dist/bin.js` — monorepo development layout
 *    (`packages/vscode-ext` next to `packages/lsp`).
 * 4. `<extension>/node_modules/@proofgate/lsp/dist/bin.js` — when the server is
 *    installed as a dependency of the extension.
 */

import path from 'node:path';

export const SERVER_ENV_VAR = 'PROOFGATE_LSP_SERVER';
export const SERVER_RELATIVE_PATH = ['dist', 'server', 'bin.js'];

export interface ServerCandidate {
  path: string;
  source: string;
}

export interface ResolvedServer extends ServerCandidate {
  /** Command used to spawn the server (the current Node binary by default). */
  command: string;
  args: string[];
}

export function serverCandidates(extensionPath: string): ServerCandidate[] {
  return [
    { path: path.join(extensionPath, ...SERVER_RELATIVE_PATH), source: 'packaged copy inside the extension' },
    { path: path.join(extensionPath, '..', 'lsp', 'dist', 'bin.js'), source: 'monorepo workspace (packages/lsp)' },
    {
      path: path.join(extensionPath, 'node_modules', '@proofgate', 'lsp', 'dist', 'bin.js'),
      source: 'node_modules/@proofgate/lsp',
    },
  ];
}

export interface ResolveOptions {
  extensionPath: string;
  env?: NodeJS.ProcessEnv;
  exists?: (candidate: string) => boolean;
  /** Defaults to the running Node binary: no PATH lookup for `node`. */
  nodePath?: string;
}

export type ResolveResult =
  | { ok: true; server: ResolvedServer }
  | { ok: false; message: string; candidates: ServerCandidate[] };

export function resolveServer(options: ResolveOptions): ResolveResult {
  const exists = options.exists ?? ((): boolean => false);
  const nodePath = options.nodePath ?? process.execPath;

  const override = options.env?.[SERVER_ENV_VAR];
  if (override && override.trim().length > 0) {
    return {
      ok: true,
      server: { path: override.trim(), source: `${SERVER_ENV_VAR} environment variable`, command: nodePath, args: [override.trim()] },
    };
  }

  const candidates = serverCandidates(options.extensionPath);
  const found = candidates.find((candidate) => exists(candidate.path));
  if (!found) {
    return {
      ok: false,
      candidates,
      message: [
        'ProofGate language server not found. Build it with `pnpm --filter @proofgate/lsp build`,',
        `or set ${SERVER_ENV_VAR} to the built bin.js. Searched:`,
        ...candidates.map((candidate) => `  - ${candidate.path} (${candidate.source})`),
      ].join('\n'),
    };
  }

  return {
    ok: true,
    server: { ...found, command: nodePath, args: [found.path] },
  };
}
