/**
 * Minimal, dependency-free glob matcher for repo-relative POSIX paths.
 *
 * Supports `*` (no slash), `**` (any depth), `?` (single char) and literal
 * characters. Good enough for `.gitignore` and `.proofgate/config.json`
 * patterns without pulling in a matcher dependency.
 */

const cache = new Map<string, RegExp>();

export function globToRegExp(glob: string): RegExp {
  const cached = cache.get(glob);
  if (cached) return cached;

  let out = '';
  for (let i = 0; i < glob.length; i += 1) {
    const char = glob[i]!;
    if (char === '*') {
      if (glob[i + 1] === '*') {
        // `**/` -> any number of leading directories, `**` -> anything
        if (glob[i + 2] === '/') {
          out += '(?:.*/)?';
          i += 2;
        } else {
          out += '.*';
          i += 1;
        }
      } else {
        out += '[^/]*';
      }
      continue;
    }
    if (char === '?') {
      out += '[^/]';
      continue;
    }
    if ('\\^$.|+()[]{}'.includes(char)) {
      out += `\\${char}`;
      continue;
    }
    out += char;
  }

  const regex = new RegExp(`^${out}$`);
  cache.set(glob, regex);
  return regex;
}

/** Patterns without a slash match any path segment (gitignore-like). */
export function matchesGlob(pattern: string, posixPath: string): boolean {
  const trimmed = pattern.replace(/^\.\//, '').replace(/\/$/, '');
  if (trimmed === '') return false;
  if (!trimmed.includes('/')) {
    // Match the last segment or any intermediate directory segment.
    const segments = posixPath.split('/');
    if (segments.some((segment) => globToRegExp(trimmed).test(segment))) return true;
  }
  return globToRegExp(trimmed).test(posixPath);
}

export function matchesAnyGlob(patterns: string[], posixPath: string): boolean {
  return patterns.some((pattern) => matchesGlob(pattern, posixPath));
}
