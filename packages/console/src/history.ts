import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { Finding, GateStatus, ScanResult } from '@proofgate/types';

/**
 * Saved scans.
 *
 * A scan is a snapshot: without a copy of it there is no way to say what is new
 * since last time. Scans are written as one JSON file each, outside the
 * repository being scanned (so the console never writes into a user's code),
 * and the store keeps only the most recent ones.
 */

export const HISTORY_MAX_SCANS = 50;

const ID_PATTERN = /^[A-Za-z0-9_-]{1,80}$/u;

export class HistoryError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

export interface HistoryEntry {
  id: string;
  savedAt: string;
  rootDir: string;
  mode: string;
  gateStatus: GateStatus;
  gateReason: string;
  counts: { block: number; warn: number; pass: number };
  findings: number;
  filesRead: number;
  filesTotal: number;
  durationMs: number;
}

export interface StoredScan extends HistoryEntry {
  result: ScanResult;
}

export interface HistoryStore {
  readonly baseDir: string;
  save(result: ScanResult): HistoryEntry;
  list(rootDir?: string): HistoryEntry[];
  get(id: string): StoredScan;
  remove(id: string): boolean;
  clear(rootDir?: string): number;
}

interface StoredFile {
  schemaVersion: 1;
  entry: HistoryEntry;
  result: ScanResult;
}

function toEntry(id: string, savedAt: string, result: ScanResult): HistoryEntry {
  return {
    id,
    savedAt,
    rootDir: result.rootDir,
    mode: result.mode,
    gateStatus: result.gateStatus,
    gateReason: result.gateReason,
    counts: result.counts,
    findings: result.findings.length,
    filesRead: result.filesRead,
    filesTotal: result.filesTotal,
    durationMs: result.durationMs,
  };
}

/**
 * Opens the store of saved scans.
 *
 * `baseDir` wins; otherwise `PROOFGATE_CONSOLE_SCANS_DIR`, otherwise
 * `~/.proofgate/console-scans`.
 */
export function createHistoryStore(requested?: string): HistoryStore {
  const configured = (process.env.PROOFGATE_CONSOLE_SCANS_DIR ?? '').trim();
  const baseDir =
    requested ?? (configured.length > 0 ? configured : path.join(os.homedir(), '.proofgate', 'console-scans'));
  fs.mkdirSync(baseDir, { recursive: true });

  function fileFor(id: string): string {
    if (!ID_PATTERN.test(id)) throw new HistoryError('that is not a scan id', 400);
    return path.join(baseDir, `${id}.json`);
  }

  function read(file: string): StoredFile | null {
    try {
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as StoredFile;
      if (!parsed || parsed.schemaVersion !== 1 || !parsed.entry || !parsed.result) return null;
      return parsed;
    } catch {
      return null; // unreadable or written by a newer console: ignore it
    }
  }

  function all(): StoredScan[] {
    let names: string[];
    try {
      names = fs.readdirSync(baseDir);
    } catch {
      return [];
    }

    const scans: StoredScan[] = [];
    for (const name of names) {
      if (!name.endsWith('.json')) continue;
      const id = name.slice(0, -'.json'.length);
      if (!ID_PATTERN.test(id)) continue;
      const stored = read(path.join(baseDir, name));
      if (!stored) continue;
      scans.push({ ...stored.entry, id, result: stored.result });
    }
    // Newest first; the id breaks a tie so the order is stable.
    scans.sort((left, right) =>
      left.savedAt === right.savedAt ? (left.id < right.id ? 1 : -1) : left.savedAt < right.savedAt ? 1 : -1,
    );
    return scans;
  }

  function prune(): void {
    const scans = all();
    for (const scan of scans.slice(HISTORY_MAX_SCANS)) {
      try {
        fs.rmSync(path.join(baseDir, `${scan.id}.json`), { force: true });
      } catch {
        /* someone else's file, or already gone */
      }
    }
  }

  function entryOf(scan: StoredScan): HistoryEntry {
    const { result: _result, ...entry } = scan;
    return entry;
  }

  return {
    baseDir,

    save(result: ScanResult): HistoryEntry {
      const savedAt = new Date().toISOString();
      // Sortable, unique, and safe as a file name.
      const id = `${savedAt.replace(/[:.]/gu, '-')}-${randomUUID().slice(0, 8)}`;
      const entry = toEntry(id, savedAt, result);
      const payload: StoredFile = { schemaVersion: 1, entry, result };

      fs.mkdirSync(baseDir, { recursive: true });
      fs.writeFileSync(path.join(baseDir, `${id}.json`), `${JSON.stringify(payload)}\n`, 'utf8');
      prune();
      return entry;
    },

    list(rootDir?: string): HistoryEntry[] {
      const wanted = rootDir ? path.resolve(rootDir) : null;
      return all()
        .filter((scan) => !wanted || path.resolve(scan.rootDir) === wanted)
        .map(entryOf);
    },

    get(id: string): StoredScan {
      const stored = read(fileFor(id));
      if (!stored) throw new HistoryError(`no saved scan with id ${id}`, 404);
      return { ...stored.entry, id, result: stored.result };
    },

    remove(id: string): boolean {
      const file = fileFor(id);
      if (!fs.existsSync(file)) return false;
      fs.rmSync(file, { force: true });
      return true;
    },

    clear(rootDir?: string): number {
      const wanted = rootDir ? path.resolve(rootDir) : null;
      let removed = 0;
      for (const scan of all()) {
        if (wanted && path.resolve(scan.rootDir) !== wanted) continue;
        try {
          fs.rmSync(path.join(baseDir, `${scan.id}.json`), { force: true });
          removed += 1;
        } catch {
          /* someone else's file */
        }
      }
      return removed;
    },
  };
}

export interface ScanDiff {
  from: { gateStatus: GateStatus; findings: number; counts: { block: number; warn: number; pass: number } };
  to: { gateStatus: GateStatus; findings: number; counts: { block: number; warn: number; pass: number } };
  /** In the newer scan, not in the older one. */
  added: Finding[];
  /** In the older scan, not in the newer one. */
  fixed: Finding[];
  /** Present in both, but with a different severity, gate action or line. */
  changed: Array<{ before: Finding; after: Finding }>;
  unchanged: number;
}

function summaryOf(result: ScanResult): ScanDiff['from'] {
  return { gateStatus: result.gateStatus, findings: result.findings.length, counts: result.counts };
}

/**
 * Compares two scans by finding id.
 *
 * The id covers the rule, the location and the AST hash, so code that moved or
 * changed shows up as one fixed and one added finding rather than as a match.
 */
export function diffScans(from: ScanResult, to: ScanResult): ScanDiff {
  const before = new Map(from.findings.map((finding) => [finding.id, finding]));
  const added: Finding[] = [];
  const changed: Array<{ before: Finding; after: Finding }> = [];
  let unchanged = 0;

  for (const finding of to.findings) {
    const earlier = before.get(finding.id);
    if (!earlier) {
      added.push(finding);
      continue;
    }
    before.delete(finding.id);
    const same =
      earlier.severity === finding.severity &&
      earlier.gateAction === finding.gateAction &&
      earlier.startLine === finding.startLine;
    if (same) unchanged += 1;
    else changed.push({ before: earlier, after: finding });
  }

  const fixed = from.findings.filter((finding) => before.has(finding.id));

  return {
    from: summaryOf(from),
    to: summaryOf(to),
    added,
    fixed,
    changed,
    unchanged,
  };
}
