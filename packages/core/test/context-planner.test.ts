import { describe, expect, it } from 'vitest';
import type { FileIR } from '@proofgate/types';
import { planContext } from '../src/analysis/context-planner';

function fileIR(filePath: string, imports: string[] = []): FileIR {
  return {
    filePath,
    contentHash: 'x',
    routes: [],
    serverActions: [],
    functions: [],
    imports: imports.map((source) => ({
      source: `./${source}`,
      resolvedFilePath: source,
      isRelative: true,
      specifiers: [],
      line: 1,
    })),
    sinks: [],
    secrets: [],
    configIssues: [],
    warnings: [],
  };
}

describe('context planner', () => {
  const fileIRs = [
    fileIR('src/routes/user.ts', ['src/db.ts', 'src/utils/validate.ts']),
    fileIR('src/db.ts'),
    fileIR('src/utils/validate.ts'),
    fileIR('src/app.ts', ['src/routes/user.ts']),
    fileIR('src/unrelated.ts'),
  ];

  it('includes everything for a full scan', () => {
    const plan = planContext({ fileIRs, changedFiles: [], maxFiles: 40, maxDepth: 5 });
    expect(plan.inContext.size).toBe(fileIRs.length);
    expect(plan.trace.every((item) => item.direction === 'seed')).toBe(true);
  });

  it('walks up to importers and down to dependencies', () => {
    const plan = planContext({ fileIRs, changedFiles: ['src/routes/user.ts'], maxFiles: 40, maxDepth: 5 });

    expect(plan.inContext.has('src/routes/user.ts')).toBe(true);
    expect(plan.inContext.has('src/app.ts')).toBe(true); // up: imports the changed file
    expect(plan.inContext.has('src/db.ts')).toBe(true); // down: imported by the changed file
    expect(plan.inContext.has('src/utils/validate.ts')).toBe(true);
    expect(plan.inContext.has('src/unrelated.ts')).toBe(false);
  });

  it('records a reason and a distance for every included file', () => {
    const plan = planContext({ fileIRs, changedFiles: ['src/routes/user.ts'], maxFiles: 40, maxDepth: 5 });
    const app = plan.trace.find((item) => item.filePath === 'src/app.ts')!;
    expect(app.direction).toBe('up');
    expect(app.distance).toBe(1);
    expect(app.reason).toContain('imports');

    const db = plan.trace.find((item) => item.filePath === 'src/db.ts')!;
    expect(db.direction).toBe('down');
    expect(db.reason).toContain('imported by');
  });

  it('caps the window and warns when it truncates', () => {
    const plan = planContext({ fileIRs, changedFiles: ['src/routes/user.ts'], maxFiles: 2, maxDepth: 5 });
    expect(plan.inContext.size).toBe(2);
    expect(plan.warnings.join(' ')).toContain('capped at 2 files');
  });

  it('falls back to a full scan when no changed file is part of the source set', () => {
    const plan = planContext({ fileIRs, changedFiles: ['README.md'], maxFiles: 40, maxDepth: 5 });
    expect(plan.inContext.size).toBe(fileIRs.length);
    expect(plan.warnings.join(' ')).toContain('scanning everything');
  });
});
