import { matchesGlob } from './glob';

/** `/api/orders/:id` -> `/api/orders/*` so public-route globs can match it. */
export function routeToGlob(routePath: string): string {
  return routePath
    .split('/')
    .map((segment) => (segment.startsWith(':') || segment.startsWith('*') ? '*' : segment))
    .join('/');
}

/** Returns the pattern that made the route public, or null. */
export function matchingPublicPattern(routePath: string, patterns: string[]): string | null {
  const globPath = routeToGlob(routePath);
  for (const pattern of patterns) {
    if (matchesGlob(pattern, globPath) || matchesGlob(pattern, `${globPath}/`)) return pattern;
  }
  return null;
}

/** `:id` / `*` segments of a route path. */
export function routePathParams(routePath: string): string[] {
  return routePath
    .split('/')
    .filter((segment) => segment.startsWith(':'))
    .map((segment) => segment.slice(1));
}
