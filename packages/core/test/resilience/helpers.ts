import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

/** Shared helpers for the chaos/resilience suite. */

export function writeFiles(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const target = path.join(root, ...rel.split('/'));
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, content, 'utf8');
  }
}

export function makeRepo(files: Record<string, string> = {}): string {
  // OS temp dir: deliberately outside any git work tree.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-chaos-'));
  writeFiles(dir, files);
  return dir;
}

export function removeRepo(dir: string): void {
  fs.rmSync(dir, { recursive: true, force: true });
}

export function collectRepos(): { track(dir: string): string; cleanup(): void } {
  const dirs: string[] = [];
  return {
    track(dir: string): string {
      dirs.push(dir);
      return dir;
    },
    cleanup(): void {
      while (dirs.length > 0) removeRepo(dirs.pop()!);
    },
  };
}
