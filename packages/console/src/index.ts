/**
 * @proofgate/console — local web UI over the analysis engine.
 *
 * This is the lightweight console (milestone 3 preview), not the Next.js
 * dashboard from PRD milestone 8. It exists so findings, attack paths and the
 * context budget can be inspected interactively while the engine is built.
 */

export {
  buildWindowsPickScript,
  createConsoleServer,
  createPlatformPicker,
  listDirectories,
  PickerUnsupportedError,
  startConsole,
} from './server';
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
export type {
  BrowseEntry,
  BrowseResponse,
  ConsoleOptions,
  PickKind,
  PickRequest,
  PickResult,
  Picker,
  ScanRequest,
  StartedConsole,
} from './server';
