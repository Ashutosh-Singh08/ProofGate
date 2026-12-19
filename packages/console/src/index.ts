/**
 * @proofgate/console — local web UI over the analysis engine.
 *
 * This is the lightweight console (milestone 3 preview), not the Next.js
 * dashboard from PRD milestone 8. It exists so findings, attack paths and the
 * context budget can be inspected interactively while the engine is built.
 */

export { createConsoleServer, listDirectories, startConsole } from './server';
export type { BrowseEntry, BrowseResponse, ConsoleOptions, ScanRequest, StartedConsole } from './server';
