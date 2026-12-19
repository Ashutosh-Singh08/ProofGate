/**
 * `proofgate` CLI — milestone 4.
 *
 * Commands: `init`, `scan`, `decide`, `decisions`, `hook`, `pull-decisions`, `ui`.
 * (`fix` needs the exploit-verified patch loop and arrives with milestone 5.)
 */

export { CLI_PACKAGE, CLI_VERSION } from './version';
export { createProgram, runCli } from './program';
export type { CliRunResult } from './program';
export type { CliDeps, CliIO } from './io';
export { processIO } from './io';

export { runInit, profileRepo } from './commands/init';
export type { InitResult } from './commands/init';
export { runScan, blockingFindings } from './commands/scan';
export type { ScanCommandOptions, ScanCommandResult } from './commands/scan';
export { runDecide, parseExpiry, findFinding } from './commands/decide';
export type { DecideOptions, DecideResult } from './commands/decide';
export { runDecisions } from './commands/decisions';
export { runHook, hookStatus, hooksDir, HOOK_MARKER, HOOK_BACKUP } from './commands/hook';
export { runPullDecisions } from './commands/pull-decisions';
export type { PullDecisionsOptions, PullResult } from './commands/pull-decisions';
export { runUi } from './commands/ui';
export { renderText } from './render';
