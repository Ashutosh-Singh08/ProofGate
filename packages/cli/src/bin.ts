#!/usr/bin/env node
import { runCli } from './program';

void runCli(process.argv)
  .then((result) => {
    process.exitCode = result.exitCode;
    if (!result.cleanup) return;

    // A command left something running (`ui`): stop it cleanly on Ctrl+C.
    const stop = (): void => {
      void result.cleanup!().finally(() => {
        process.exit(result.exitCode);
      });
    };
    process.once('SIGINT', stop);
    process.once('SIGTERM', stop);
  })
  .catch((error: unknown) => {
    process.stderr.write(`proofgate failed: ${(error as Error).message}\n`);
    process.exitCode = 2;
  });
