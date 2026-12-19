import type { FastifyInstance } from 'fastify';
import { registerAuthRoutes } from './auth';
import { registerDecisionRoutes } from './decisions';
import type { RouteDeps } from './deps';
import { registerHealthRoutes, registerMetricsRoute } from './health';
import { registerRepoRoutes } from './repos';
import { registerScanRoutes } from './scans';
import { registerTrendRoutes } from './trends';
import { registerVerificationRoutes } from './verifications';

export function registerRoutes(app: FastifyInstance, deps: RouteDeps): void {
  registerHealthRoutes(app, deps);
  registerMetricsRoute(app, deps);
  registerAuthRoutes(app, deps);
  registerRepoRoutes(app, deps);
  registerScanRoutes(app, deps);
  registerVerificationRoutes(app, deps);
  registerDecisionRoutes(app, deps);
  registerTrendRoutes(app, deps);
}

export type { RouteDeps };
