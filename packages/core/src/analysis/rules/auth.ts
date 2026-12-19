import type { RouteNode } from '@proofgate/types';
import type { SinkHit } from '../types';
import type { CoreRule, CoreRuleContext } from './rule-context';
import { makeFinding } from './helpers';

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE', 'ALL', 'ACTION']);

function hitsByRoute(ctx: CoreRuleContext): Map<string, SinkHit[]> {
  const map = new Map<string, SinkHit[]>();
  for (const run of ctx.routeRuns) {
    const list = map.get(run.route.id) ?? [];
    list.push(...run.hits);
    map.set(run.route.id, list);
  }
  return map;
}

/**
 * Missing authentication.
 *
 * A route is reported when no middleware guard applies AND no inline
 * early-return auth check exists, and the route is sensitive:
 *   - attacker data reaches a sink through it (real impact), or
 *   - it changes state (POST/PUT/PATCH/DELETE) — reported for human review.
 *
 * Routes matching `publicRoutes` in the config are never reported.
 */
export const authRule: CoreRule = {
  id: 'auth',
  cwe: 'CWE-306',
  title: 'Missing authentication',
  description: 'A sensitive route is reachable without any authentication guard.',
  run(ctx) {
    const findings = [];
    const hits = hitsByRoute(ctx);

    for (const route of ctx.routes.values()) {
      if (route.publicReason) continue;
      if (route.authGuarded) continue;

      const routeHits = hits.get(route.id) ?? [];
      const mutating = MUTATING_METHODS.has(route.method);
      if (routeHits.length === 0 && !mutating) continue;

      const primaryHit = routeHits[0];

      findings.push(
        makeFinding(ctx, {
          ruleId: 'auth',
          cwe: 'CWE-306',
          title: `Unauthenticated ${route.method} ${route.path}`,
          metrics: routeHits.length > 0
            ? { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'N' }
            : { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'L', I: 'L', A: 'N' },
          hit: primaryHit,
          route,
          filePath: route.filePath,
          startLine: route.startLine,
          endLine: route.endLine,
          symbolName: `${route.method} ${route.path}`,
          status: routeHits.length > 0 ? undefined : 'needs_human_review',
          evidence: [
            `no authentication middleware applies to ${route.method} ${route.path}`,
            route.guards.length === 0
              ? 'no middleware guards were resolved for this route'
              : `resolved guards are not authentication guards: ${route.guards.map((guard) => guard.name).join(', ')}`,
            routeHits.length > 0
              ? `unauthenticated request data reaches ${primaryHit?.callee ?? 'a sink'}`
              : 'the route changes state but no guard protects it',
          ],
          remediation:
            'Register an authentication middleware before the route (app.use(auth) above the mount) or add an early-return check such as `if (!req.user) return res.status(401)`.',
        }),
      );
    }

    return findings;
  },
};

export function isMutatingRoute(route: RouteNode): boolean {
  return MUTATING_METHODS.has(route.method);
}
