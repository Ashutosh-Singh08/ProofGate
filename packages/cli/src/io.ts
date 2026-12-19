import fs from 'node:fs';
import path from 'node:path';

/** Everything the CLI writes goes through this, so tests can capture it. */
export interface CliIO {
  out(line: string): void;
  err(line: string): void;
}

export const processIO: CliIO = {
  out(line: string): void {
    process.stdout.write(`${line}\n`);
  },
  err(line: string): void {
    process.stderr.write(`${line}\n`);
  },
};

export interface CliDeps {
  io: CliIO;
  /** Working directory used to resolve relative paths. */
  cwd: string;
  /** Injected for tests; defaults to the real constants. */
  now: () => Date;
  env: NodeJS.ProcessEnv;
}

export function writeFileEnsureDir(filePath: string, contents: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, contents, 'utf8');
}

export function readJsonFile<T>(filePath: string): T | null {
  try {
    if (!fs.existsSync(filePath)) return null;
    return JSON.parse(fs.readFileSync(filePath, 'utf8')) as T;
  } catch {
    return null;
  }
}

export function proofgateDir(rootDir: string): string {
  return path.join(rootDir, '.proofgate');
}
