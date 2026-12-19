import path from 'node:path';
import { startConsole, type StartedConsole } from '@proofgate/console';
import type { CliDeps } from '../io';

export interface UiOptions {
  port?: number;
  host?: string;
  root?: string;
}

/** Start the local console and print its URL. Resolves when the server is up. */
export async function runUi(deps: CliDeps, options: UiOptions = {}): Promise<{ exitCode: number; started?: StartedConsole }> {
  const { io, cwd } = deps;
  const rootDir = path.resolve(cwd, options.root ?? '.');

  try {
    const started = await startConsole({
      host: options.host ?? '127.0.0.1',
      port: options.port ?? 4173,
      defaultRoot: rootDir,
      fixtures: [rootDir],
    });
    io.out(`ProofGate console listening on ${started.url}`);
    io.out('Press Ctrl+C to stop.');
    return { exitCode: 0, started };
  } catch (error) {
    io.err(`could not start the console: ${(error as Error).message}`);
    return { exitCode: 2 };
  }
}
