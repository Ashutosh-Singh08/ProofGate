import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { getChangedFiles } from '../src/analysis/context-planner';

describe('getChangedFiles', () => {
  it('returns nothing for a full scan', () => {
    const result = getChangedFiles({ rootDir: process.cwd(), mode: 'full' });
    expect(result.files).toEqual([]);
    expect(result.degraded).toBe(false);
  });

  it('degrades gracefully outside a git repository', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'proofgate-nogit-'));
    try {
      const result = getChangedFiles({ rootDir: dir, mode: 'staged' });
      expect(result.degraded).toBe(true);
      expect(result.files).toEqual([]);
      expect(result.warnings.join(' ')).toContain('full scan');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('rebases git paths onto a sub-directory root', () => {
    // This repository is a git work tree; analysing a sub-directory must still
    // produce paths relative to that sub-directory.
    const subDir = path.resolve(__dirname, '..', 'src');
    const result = getChangedFiles({ rootDir: subDir, mode: 'staged' });
    expect(result.degraded).toBe(false);
    for (const file of result.files) {
      expect(file.startsWith('..')).toBe(false);
    }
  });
});
