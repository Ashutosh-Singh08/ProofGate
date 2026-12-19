import path from 'node:path';

/** Convert any platform path to POSIX separators. */
export function toPosix(p: string): string {
  return p.split(path.sep).join('/').replace(/\\/g, '/');
}

/**
 * Repo-relative POSIX path.
 *
 * Every path that leaves this module is POSIX and relative to the repo root,
 * so Windows `\`, CRLF and Linux `/` never mismatch cache keys, git diffs or
 * finding ids.
 */
export function relPosix(rootDir: string, absolute: string): string {
  const rel = path.relative(rootDir, absolute);
  return toPosix(rel);
}

export function absFromPosix(rootDir: string, relative: string): string {
  return path.resolve(rootDir, relative.split('/').join(path.sep));
}

export function isInside(rootDir: string, absolute: string): boolean {
  const rel = path.relative(rootDir, absolute);
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

/** Normalise `a//b/./c` -> `a/b/c`. */
export function normalizePosix(p: string): string {
  const parts = p.split('/');
  const out: string[] = [];
  for (const part of parts) {
    if (part === '' || part === '.') continue;
    if (part === '..') {
      if (out.length > 0 && out[out.length - 1] !== '..') out.pop();
      else out.push('..');
      continue;
    }
    out.push(part);
  }
  return out.join('/');
}

/** Join URL-ish route segments without double slashes. */
export function joinRoutePath(prefix: string, routePath: string): string {
  const a = prefix === '/' ? '' : prefix.replace(/\/+$/, '');
  const b = routePath.startsWith('/') ? routePath : `/${routePath}`;
  const joined = `${a}${b}`;
  const normalized = joined.replace(/\/{2,}/g, '/');
  return normalized.length > 1 ? normalized.replace(/\/+$/, '') : normalized || '/';
}
