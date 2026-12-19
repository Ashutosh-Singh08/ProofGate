import fs from 'node:fs';
import path from 'node:path';
import type { CallGraph, FileIR } from '@proofgate/types';
import type { SummaryEntry } from '../analysis/types';
import { sha256 } from '../util/hash';

/**
 * Content-addressed summary cache.
 *
 * A cached function summary is only reused when *everything it can depend on*
 * is byte-identical: the file it lives in, every file it can reach through
 * imports and resolved calls, the analyser version and the sanitiser/guard
 * configuration. Any of those changing invalidates the entry, so a cache hit
 * can never change a finding — it can only save work.
 *
 * Storage is a single JSON file written atomically (`write .tmp` + `rename`)
 * and re-validated on load; a corrupt file is discarded and rebuilt rather
 * than crashing the scan.
 */

/** Bump whenever taint/CFG semantics change — old entries are then ignored. */
export const ANALYZER_VERSION = '2026.12.1';
export const CACHE_SCHEMA_VERSION = 1;
export const CACHE_FILE_NAME = 'cache.json';

/** Hard caps: a cache is an optimisation, never a memory leak. */
const MAX_ENTRIES = 5_000;
const MAX_CLOSURE_FILES = 2_000;

interface CacheFileShape {
  schemaVersion: number;
  analyzerVersion: string;
  entries: Record<string, Record<string, SummaryEntry>>;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isSinkHit(value: unknown): boolean {
  if (!isObject(value)) return false;
  return (
    typeof value.sinkType === 'string' &&
    typeof value.callee === 'string' &&
    typeof value.filePath === 'string' &&
    typeof value.line === 'number' &&
    typeof value.argIndex === 'number' &&
    typeof value.taint === 'string' &&
    Array.isArray(value.via)
  );
}

/** Defensive shape check: JSON from disk is untrusted input. */
export function isSummaryEntry(value: unknown): value is SummaryEntry {
  if (!isObject(value)) return false;
  if (typeof value.functionId !== 'string') return false;
  if (!isObject(value.paramToSinkHits) || !isObject(value.paramToReturn)) return false;
  if (!Array.isArray(value.unconditionalSinkHits) || !Array.isArray(value.sanitizedParams)) return false;
  if (typeof value.returnsTainted !== 'boolean' || typeof value.widened !== 'boolean') return false;
  if (typeof value.iterations !== 'number') return false;

  for (const hits of Object.values(value.paramToSinkHits)) {
    if (!Array.isArray(hits) || !hits.every(isSinkHit)) return false;
  }
  if (!value.unconditionalSinkHits.every(isSinkHit)) return false;
  return true;
}

/**
 * Where the cache lives.
 *
 * `undefined` means "use `<root>/.proofgate`", but only when that directory
 * already exists — a scan must never create files in a repository that has not
 * opted in with `proofgate init`. `null` disables caching entirely.
 */
export function resolveCacheDir(rootDir: string, cacheDir: string | null | undefined): string | null {
  if (cacheDir === null) return null;
  if (cacheDir !== undefined) return path.resolve(cacheDir);
  const dir = path.join(path.resolve(rootDir), '.proofgate');
  try {
    return fs.statSync(dir).isDirectory() ? dir : null;
  } catch {
    return null;
  }
}

export class AstCache {
  readonly filePath: string;
  readonly warnings: string[] = [];
  /** True when an unreadable/corrupt cache file was found and discarded. */
  recovered = false;
  /** Keys read or written during this run; everything else is dropped on save. */
  private readonly touched = new Set<string>();
  private readonly entries = new Map<string, Map<string, SummaryEntry>>();
  private dirty = false;

  private constructor(filePath: string) {
    this.filePath = filePath;
  }

  /** Open (and lazily validate) the cache file. Never throws. */
  static open(dir: string, fileName: string = CACHE_FILE_NAME): AstCache {
    const cache = new AstCache(path.join(dir, fileName));
    cache.load();
    return cache;
  }

  private load(): void {
    let raw: string;
    try {
      if (!fs.existsSync(this.filePath)) return;
      raw = fs.readFileSync(this.filePath, 'utf8');
    } catch (error) {
      this.warnings.push(`ast cache unreadable (${(error as Error).message}); rebuilding it`);
      this.recovered = true;
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      this.warnings.push(`ast cache at ${this.filePath} is corrupt; discarding it and rebuilding`);
      this.recovered = true;
      this.discard();
      return;
    }

    if (!isObject(parsed) || parsed.schemaVersion !== CACHE_SCHEMA_VERSION || parsed.analyzerVersion !== ANALYZER_VERSION) {
      // Not corrupt, just from another engine version: silently start empty.
      return;
    }
    if (!isObject(parsed.entries)) {
      this.warnings.push(`ast cache at ${this.filePath} has no entries object; discarding it`);
      this.recovered = true;
      this.discard();
      return;
    }

    for (const [key, value] of Object.entries(parsed.entries as Record<string, unknown>)) {
      if (!isObject(value)) continue;
      const bucket = new Map<string, SummaryEntry>();
      for (const [functionId, entry] of Object.entries(value)) {
        if (isSummaryEntry(entry) && entry.functionId === functionId) bucket.set(functionId, entry);
      }
      if (bucket.size > 0) this.entries.set(key, bucket);
    }
  }

  private discard(): void {
    try {
      fs.rmSync(this.filePath, { force: true });
    } catch {
      /* best effort: a stale file is re-validated on the next run */
    }
    this.entries.clear();
  }

  /** Summaries stored under `key`, or `undefined` on a miss. */
  read(key: string): ReadonlyMap<string, SummaryEntry> | undefined {
    this.touched.add(key);
    return this.entries.get(key);
  }

  /** Store one function summary; merges into whatever is already under `key`. */
  write(key: string, entry: SummaryEntry): void {
    this.touched.add(key);
    const bucket = this.entries.get(key) ?? new Map<string, SummaryEntry>();
    bucket.set(entry.functionId, entry);
    this.entries.set(key, bucket);
    this.dirty = true;
  }

  /** Number of cached function summaries currently held. */
  get size(): number {
    let total = 0;
    for (const bucket of this.entries.values()) total += bucket.size;
    return total;
  }

  /** Persist atomically. Returns false (and records a warning) on failure. */
  save(): boolean {
    if (!this.dirty && !this.recovered) return true;

    // Keep only what this run actually used, then enforce the size cap.
    for (const key of [...this.entries.keys()]) {
      if (!this.touched.has(key)) this.entries.delete(key);
    }
    while (this.entries.size > MAX_ENTRIES) {
      const oldest = this.entries.keys().next();
      if (oldest.done) break;
      this.entries.delete(oldest.value);
    }

    const payload: CacheFileShape = {
      schemaVersion: CACHE_SCHEMA_VERSION,
      analyzerVersion: ANALYZER_VERSION,
      entries: {},
    };
    for (const [key, bucket] of this.entries) {
      const functions: Record<string, SummaryEntry> = {};
      for (const [functionId, entry] of bucket) functions[functionId] = entry;
      payload.entries[key] = functions;
    }

    const tmp = `${this.filePath}.${process.pid}.tmp`;
    try {
      fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
      fs.writeFileSync(tmp, JSON.stringify(payload), 'utf8');
      fs.renameSync(tmp, this.filePath);
      this.dirty = false;
      this.recovered = false;
      return true;
    } catch (error) {
      this.warnings.push(`could not write ast cache (${(error as Error).message}); continuing without it`);
      try {
        fs.rmSync(tmp, { force: true });
      } catch {
        /* ignore */
      }
      return false;
    }
  }
}

export interface FileCacheKeyOptions {
  fileIRs: FileIR[];
  callGraph: CallGraph;
  /** Function id -> repo-relative POSIX path. */
  functionFilePath: Map<string, string>;
  /** Files inside the bounded context window. */
  inContext: Set<string>;
  /** Fingerprint of everything in `.proofgate/config.json` that changes results. */
  configFingerprint: string;
}

/**
 * One cache key per file.
 *
 * The key covers the transitive closure of files the analysed code can reach
 * (import edges plus resolved call edges), so the key is conservative: it
 * invalidates more often than strictly necessary, never less.
 */
export function buildFileCacheKeys(options: FileCacheKeyOptions): Map<string, string> {
  const { fileIRs, callGraph, functionFilePath, inContext, configFingerprint } = options;

  const hashByPath = new Map<string, string>();
  const importsByPath = new Map<string, string[]>();
  for (const fileIR of fileIRs) {
    hashByPath.set(fileIR.filePath, fileIR.contentHash);
    importsByPath.set(
      fileIR.filePath,
      fileIR.imports.map((edge) => edge.resolvedFilePath).filter((target): target is string => target !== null),
    );
  }

  const calleeFilesByPath = new Map<string, string[]>();
  for (const edge of callGraph.edges) {
    if (!edge.resolved) continue;
    const from = functionFilePath.get(edge.from);
    const to = functionFilePath.get(edge.to);
    if (!from || !to || from === to) continue;
    const list = calleeFilesByPath.get(from) ?? [];
    list.push(to);
    calleeFilesByPath.set(from, list);
  }

  const isKnown = (filePath: string): boolean => hashByPath.has(filePath);

  const closure = (start: string): string[] => {
    const seen = new Set<string>([start]);
    const queue = [start];
    while (queue.length > 0) {
      const current = queue.pop()!;
      for (const next of [...(importsByPath.get(current) ?? []), ...(calleeFilesByPath.get(current) ?? [])]) {
        if (!isKnown(next) || seen.has(next)) continue;
        seen.add(next);
        queue.push(next);
        if (seen.size > MAX_CLOSURE_FILES) {
          // Too large to fingerprint individually: fall back to the whole repo.
          return [...hashByPath.keys()].sort();
        }
      }
    }
    return [...seen].sort();
  };

  const keys = new Map<string, string>();
  for (const filePath of inContext) {
    if (!isKnown(filePath)) continue;
    const files = closure(filePath);
    const material = [
      `analyzer:${ANALYZER_VERSION}`,
      `config:${configFingerprint}`,
      ...files.map((file) => `${file}:${hashByPath.get(file) ?? 'missing'}:${inContext.has(file) ? 1 : 0}`),
    ].join('\n');
    keys.set(filePath, sha256(material));
  }

  return keys;
}

/** Deterministic fingerprint of the analysis-relevant parts of the config. */
export function fingerprintConfig(config: unknown): string {
  return sha256(JSON.stringify(config ?? {}));
}
