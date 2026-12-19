import fs from 'node:fs';
import path from 'node:path';

/**
 * Resolve non-TypeScript assets (SQL migrations, Lua scripts) that `tsc` does
 * not copy into `dist`.
 *
 * The lookup walks up from this module to the `@proofgate/server` package root
 * and then tries `src/<rel>` and `dist/<rel>`, so the same code works when
 * running from source (vitest) and from the compiled output.
 */
export function packageRoot(): string {
  let dir = typeof __dirname === 'string' ? __dirname : process.cwd();
  for (let depth = 0; depth < 8; depth += 1) {
    const manifest = path.join(dir, 'package.json');
    try {
      const parsed = JSON.parse(fs.readFileSync(manifest, 'utf8')) as { name?: string };
      if (parsed.name === '@proofgate/server') return dir;
    } catch {
      /* keep walking */
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  throw new Error('could not locate the @proofgate/server package root');
}

export function resolveAsset(relativePath: string): string {
  const root = packageRoot();
  const candidates = [
    typeof __dirname === 'string' ? path.join(__dirname, relativePath) : null,
    path.join(root, 'src', relativePath),
    path.join(root, 'dist', relativePath),
  ].filter((candidate): candidate is string => candidate !== null);

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  throw new Error(`asset not found: ${relativePath} (looked in ${candidates.join(', ')})`);
}

export function readAsset(relativePath: string): string {
  return fs.readFileSync(resolveAsset(relativePath), 'utf8');
}

export function listAssets(relativeDir: string, extension: string): string[] {
  const dir = resolveAsset(relativeDir);
  return fs
    .readdirSync(dir)
    .filter((entry) => entry.endsWith(extension))
    .sort()
    .map((entry) => path.join(dir, entry));
}
