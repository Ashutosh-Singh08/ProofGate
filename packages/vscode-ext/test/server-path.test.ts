import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { SERVER_ENV_VAR, resolveServer, serverCandidates } from '../src/server-path';

const EXTENSION = path.join('C:', 'repo', 'packages', 'vscode-ext');

describe('serverCandidates', () => {
  it('lists the packaged copy, the workspace build and node_modules', () => {
    const candidates = serverCandidates(EXTENSION).map((candidate) => candidate.path);

    expect(candidates[0]).toBe(path.join(EXTENSION, 'dist', 'server', 'bin.js'));
    expect(candidates[1]).toBe(path.join(EXTENSION, '..', 'lsp', 'dist', 'bin.js'));
    expect(candidates[2]).toBe(path.join(EXTENSION, 'node_modules', '@proofgate', 'lsp', 'dist', 'bin.js'));
  });
});

describe('resolveServer', () => {
  it('prefers the packaged copy when it exists', () => {
    const result = resolveServer({
      extensionPath: EXTENSION,
      exists: (candidate) => candidate.endsWith(path.join('dist', 'server', 'bin.js')),
      nodePath: '/usr/bin/node',
    });

    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.server.source).toContain('packaged');
      expect(result.server.command).toBe('/usr/bin/node');
      expect(result.server.args).toEqual([path.join(EXTENSION, 'dist', 'server', 'bin.js')]);
    }
  });

  it('falls back to the monorepo build', () => {
    const result = resolveServer({
      extensionPath: EXTENSION,
      exists: (candidate) => candidate.includes(`${path.sep}lsp${path.sep}dist`),
      nodePath: 'node',
    });

    expect(result.ok).toBe(true);
    if (result.ok) expect(result.server.source).toContain('monorepo');
  });

  it('honours the environment override', () => {
    const result = resolveServer({
      extensionPath: EXTENSION,
      env: { [SERVER_ENV_VAR]: 'D:/custom/bin.js' },
      exists: () => false,
      nodePath: 'node',
    });

    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.server.path).toBe('D:/custom/bin.js');
      expect(result.server.source).toContain(SERVER_ENV_VAR);
    }
  });

  it('fails honestly and lists what it searched', () => {
    const result = resolveServer({ extensionPath: EXTENSION, exists: () => false });

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.message).toContain('not found');
      expect(result.candidates).toHaveLength(3);
      expect(result.message).toContain(SERVER_ENV_VAR);
    }
  });
});
