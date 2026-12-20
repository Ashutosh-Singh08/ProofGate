/**
 * @proofgate/console — local web UI over the analysis engine.
 *
 * This is the lightweight console (milestone 3 preview), not the Next.js
 * dashboard from PRD milestone 8. It exists so findings, attack paths and the
 * context budget can be inspected interactively while the engine is built.
 */

export {
  CLONE_ALLOWED_HOSTS,
  CLONE_MAX_BYTES,
  CLONE_STALE_AFTER_MS,
  CLONE_TIMEOUT_MS,
  cloneArguments,
  cloneRepository,
  CloneError,
  gitFailureReason,
  parseRepoUrl,
  runGit,
} from './clone';
export type { CloneOptions, CloneResult, GitRunner, RepoRef } from './clone';

export { createConsoleServer, listDirectories, startConsole } from './server';
export type { BrowseEntry, BrowseResponse, ConsoleOptions, ScanRequest, StartedConsole } from './server';

export {
  locate,
  LOCATE_AMBIGUITY_WINDOW_MS,
  LOCATE_HEAD_BYTES,
  LOCATE_MAX_DEPTH,
  LOCATE_MAX_ENTRIES,
  LOCATE_MAX_LISTED_FILES,
  LOCATE_MAX_SAMPLES,
  LOCATE_TIME_BUDGET_MS,
  LocateError,
  searchRoots,
  validateLocateRequest,
} from './locate';
export type { LocateFile, LocateOptions, LocateRequest, LocateResult, LocateSample } from './locate';

export {
  createUploadStore,
  MAX_UPLOAD_DEPTH,
  MAX_UPLOAD_FILES,
  MAX_UPLOAD_FILE_BYTES,
  MAX_UPLOAD_TOTAL_BYTES,
  resolveUploadPath,
  UploadError,
} from './upload';
export type { SkippedFile, UploadSession, UploadStore, UploadSummary } from './upload';
