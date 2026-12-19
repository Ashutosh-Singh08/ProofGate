import fs from 'node:fs';
import path from 'node:path';
import { matchesAnyGlob } from './glob';
import { relPosix, toPosix } from './paths';

export const SOURCE_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.mts',
  '.cts',
]);

/** Directories that never contain first-party source. */
export const SKIP_DIRECTORIES = new Set([
  'node_modules',
  '.git',
  '.next',
  '.turbo',
  '.cache',
  'dist',
  'build',
  'out',
  'coverage',
  'vendor',
  'tmp',
]);

export const MAX_FILE_BYTES = 500 * 1024; // PRD: skip files > 500 KB

export interface DiscoveredFile {
  absPath: string;
  relPath: string;
  sizeBytes: number;
}

export interface DiscoveryResult {
  files: DiscoveredFile[];
  warnings: string[];
  skipped: number;
}

function readGitignore(rootDir: string): string[] {
  const ignorePath = path.join(rootDir, '.gitignore');
  try {
    if (!fs.existsSync(ignorePath)) return [];
    return fs
      .readFileSync(ignorePath, 'utf8')
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0 && !line.startsWith('#') && !line.startsWith('!'));
  } catch {
    return [];
  }
}

/**
 * Fast directory walk that honours `.gitignore` (basic patterns), skips
 * build/dependency directories, minified files and files larger than 500 KB.
 */
export function discoverSourceFiles(rootDir: string, ignore: string[] = []): DiscoveryResult {
  const warnings: string[] = [];
  const files: DiscoveredFile[] = [];
  const gitignore = readGitignore(rootDir);
  const patterns = [...gitignore, ...ignore];
  let skipped = 0;

  const stack: string[] = [rootDir];
  let visited = 0;

  while (stack.length > 0) {
    const dir = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (error) {
      warnings.push(`could not read directory ${relPosix(rootDir, dir) || '.'}: ${(error as Error).message}`);
      continue;
    }

    for (const entry of entries) {
      visited += 1;
      if (visited > 200_000) {
        warnings.push('file discovery stopped: more than 200000 entries scanned');
        return { files, warnings, skipped };
      }

      const abs = path.join(dir, entry.name);
      const rel = toPosix(relPosix(rootDir, abs));

      if (entry.isDirectory()) {
        if (SKIP_DIRECTORIES.has(entry.name) || entry.name.startsWith('.')) continue;
        if (matchesAnyGlob(patterns, rel) || matchesAnyGlob(patterns, `${rel}/`)) continue;
        stack.push(abs);
        continue;
      }

      if (!entry.isFile()) continue;

      const ext = path.extname(entry.name).toLowerCase();
      if (!SOURCE_EXTENSIONS.has(ext)) continue;
      if (entry.name.endsWith('.min.js') || entry.name.endsWith('.d.ts')) continue;
      if (matchesAnyGlob(patterns, rel)) continue;

      let size = 0;
      try {
        size = fs.statSync(abs).size;
      } catch {
        skipped += 1;
        continue;
      }
      if (size > MAX_FILE_BYTES) {
        skipped += 1;
        continue;
      }

      files.push({ absPath: abs, relPath: rel, sizeBytes: size });
    }
  }

  files.sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0));
  return { files, warnings, skipped };
}
